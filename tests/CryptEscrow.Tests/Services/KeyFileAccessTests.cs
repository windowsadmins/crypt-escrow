using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using CryptEscrow.Services;
using FluentAssertions;
using Xunit;

namespace CryptEscrow.Tests.Services;

/// <summary>
/// Neither the installer nor a SYSTEM run may make a client certificate key, or a file an
/// administrator locked down, readable by every user. These change real ACLs on a temp
/// folder, so they need an elevated test run.
/// </summary>
public sealed class KeyFileAccessTests : IDisposable
{
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier EntraUser = new("S-1-12-1-1111111111-2222222222-3333333333-4444444444");

    private readonly string _data = Path.Combine(Path.GetTempPath(), "crypt-escrow-tests",
        Guid.NewGuid().ToString("N"), "ManagedEncryption");

    public KeyFileAccessTests()
    {
        // The ACL the installer gives the data folder, which lets Users read what inherits it.
        var folder = Directory.CreateDirectory(_data);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var (sid, rights) in new[]
                 {
                     (System, FileSystemRights.FullControl),
                     (Administrators, FileSystemRights.FullControl),
                     (Users, FileSystemRights.ReadAndExecute)
                 })
        {
            acl.AddAccessRule(new FileSystemAccessRule(sid, rights,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }
        folder.SetAccessControl(acl);

        Directory.CreateDirectory(Path.Combine(_data, "keys"));

        foreach (var key in new[] { "client.key", "client.pfx", Path.Combine("keys", "client.pem") })
            Write(key, protect: false, Users);
        Write("mtls.bin", protect: true);
        Write("config.yaml", protect: false);
    }

    public void Dispose() => Directory.Delete(Path.GetDirectoryName(_data)!, recursive: true);

    private void Write(string name, bool protect, params SecurityIdentifier[] readers)
    {
        var file = new FileInfo(Path.Combine(_data, name));
        File.WriteAllText(file.FullName, "x");
        var security = file.GetAccessControl();
        if (protect)
        {
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { System, Administrators })
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }
        foreach (var sid in readers)
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.Read, AccessControlType.Allow));
        file.SetAccessControl(security);
    }

    private bool UsersCanRead(string name) =>
        new FileInfo(Path.Combine(_data, name)).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Equals(Users) &&
                      r.FileSystemRights.HasFlag(FileSystemRights.ReadData));

    private void AssertKeysStayPrivate()
    {
        UsersCanRead("client.key").Should().BeFalse();
        UsersCanRead("client.pfx").Should().BeFalse();
        UsersCanRead(Path.Combine("keys", "client.pem")).Should().BeFalse();
        UsersCanRead("mtls.bin").Should().BeFalse("an administrator locked it down");
    }

    /// <summary>The data folder section of the package postinstall, run against the temp folder.</summary>
    private void RunInstallerLockdown()
    {
        var repository = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repository.FullName, "CryptEscrow.sln")))
            repository = repository.Parent!;

        var script = File.ReadAllText(Path.Combine(repository.FullName, "build", "pkg", "postinstall.ps1"));
        var start = script.IndexOf("$dirItem =", StringComparison.Ordinal);
        var end = script.IndexOf("# Create logs directory", StringComparison.Ordinal);
        start.Should().BePositive();
        end.Should().BeGreaterThan(start);

        var section = Path.Combine(Path.GetDirectoryName(_data)!, "lockdown.ps1");
        File.WriteAllText(section, $"$configDir = '{_data}'\r\n{script[start..end]}");

        var info = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true
        };
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", section })
            info.ArgumentList.Add(argument);
        info.Environment.Remove("PSModulePath");

        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        process.ExitCode.Should().Be(0, output);
    }

    [Fact]
    public void InstallerKeepsKeysPrivateAcrossUpgrades()
    {
        RunInstallerLockdown();
        RunInstallerLockdown();

        AssertKeysStayPrivate();
        UsersCanRead("config.yaml").Should().BeTrue("settings stay readable");
    }

    [Fact]
    public void SystemRunKeepsKeysPrivate()
    {
        DataDirectoryGuard.Secure(_data, lockAcl: true, ownerOf: _ => EntraUser, folderWasLocked: true);

        AssertKeysStayPrivate();
    }
}
