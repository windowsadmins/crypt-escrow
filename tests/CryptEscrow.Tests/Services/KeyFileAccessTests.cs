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

    private static FileSystemAccessRule Allow(SecurityIdentifier sid, FileSystemRights rights,
        InheritanceFlags inheritance = InheritanceFlags.None, PropagationFlags propagation = PropagationFlags.None) =>
        new(sid, rights, inheritance, propagation, AccessControlType.Allow);

    private void WriteKeyGrantingAnUnknownAccount()
    {
        Write("shared.key", protect: true);
        var file = new FileInfo(Path.Combine(_data, "shared.key"));
        var security = file.GetAccessControl();
        security.AddAccessRule(Allow(EntraUser, FileSystemRights.FullControl));
        file.SetAccessControl(security);
    }

    /// <summary>A folder whose own ACL looks locked but hands Users write access to what is in it.</summary>
    private DirectoryInfo CreateInheritOnlyWriteFolder()
    {
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var folder = Directory.CreateDirectory(Path.Combine(_data, "drop"));
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(Allow(System, FileSystemRights.FullControl, all));
        security.AddAccessRule(Allow(Administrators, FileSystemRights.FullControl, all));
        security.AddAccessRule(Allow(Users, FileSystemRights.Modify, all, PropagationFlags.InheritOnly));
        folder.SetAccessControl(security);
        return folder;
    }

    private static bool UsersCanWriteInto(DirectoryInfo folder) =>
        folder.GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(r => r.AccessControlType == AccessControlType.Allow && r.IdentityReference.Equals(Users) &&
                      r.FileSystemRights.HasFlag(FileSystemRights.WriteData));

    /// <summary>A protected entry from a time when the data folder itself was not locked.</summary>
    private FileInfo CreateProtectedFileUnderAnUnlockedFolder()
    {
        Directory.CreateDirectory(Path.Combine(_data, "logs"));
        Write(Path.Combine("logs", "held.txt"), protect: true);
        var folder = new DirectoryInfo(_data);
        var security = folder.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
        folder.SetAccessControl(security);
        return new FileInfo(Path.Combine(_data, "logs", "held.txt"));
    }

    private void SystemRun(bool wasLocked, SecurityIdentifier owner) =>
        DataDirectoryGuard.Secure(_data, lockAcl: true, ownerOf: _ => owner, folderWasLocked: wasLocked);

    [Fact]
    public void SystemRunRestrictsAKeyGrantingAnUnknownAccount()
    {
        WriteKeyGrantingAnUnknownAccount();

        SystemRun(wasLocked: true, EntraUser);

        UsersCanRead("shared.key").Should().BeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SystemRunResetsAFolderWithAnInheritOnlyWriteEntry(bool trustedOwner)
    {
        var folder = CreateInheritOnlyWriteFolder();

        SystemRun(wasLocked: true, trustedOwner ? System : EntraUser);

        UsersCanWriteInto(folder).Should().BeFalse();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SystemRunKeepsNoPermissionsFromBeforeTheFolderWasLocked(bool trustedOwner)
    {
        var file = CreateProtectedFileUnderAnUnlockedFolder();

        SystemRun(wasLocked: false, trustedOwner ? System : EntraUser);

        AssertAdministratorsOnly(file);
    }

    [Fact]
    public void InstallerRestrictsAKeyGrantingAnUnknownAccount()
    {
        WriteKeyGrantingAnUnknownAccount();

        RunInstallerLockdown();

        UsersCanRead("shared.key").Should().BeFalse();
    }

    [Fact]
    public void InstallerResetsAFolderWithAnInheritOnlyWriteEntry()
    {
        var folder = CreateInheritOnlyWriteFolder();

        RunInstallerLockdown();

        UsersCanWriteInto(folder).Should().BeFalse();
    }

    [Fact]
    public void InstallerKeepsNoPermissionsFromBeforeTheFolderWasLocked()
    {
        var file = CreateProtectedFileUnderAnUnlockedFolder();

        RunInstallerLockdown();

        AssertAdministratorsOnly(file);
        UsersCanRead("client.key").Should().BeFalse();
    }

    private static void AssertAdministratorsOnly(FileSystemInfo entry)
    {
        FileSystemSecurity security = entry is DirectoryInfo dir
            ? dir.GetAccessControl()
            : ((FileInfo)entry).GetAccessControl();
        security.AreAccessRulesProtected.Should().BeTrue();
        security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => (SecurityIdentifier)r.IdentityReference)
            .Should().OnlyContain(sid => sid == System || sid == Administrators);
    }

    /// <summary>Locked down by hand, under a name that does not say it is a key.</summary>
    private FileInfo WriteLockedFileGrantingAnUnknownAccount()
    {
        var file = new FileInfo(Path.Combine(_data, "mtls.bin"));
        var security = file.GetAccessControl();
        security.AddAccessRule(Allow(EntraUser, FileSystemRights.FullControl));
        file.SetAccessControl(security);
        return file;
    }

    private (DirectoryInfo Folder, FileInfo Child) CreateLockedFolderGrantingAnUnknownAccount()
    {
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var folder = Directory.CreateDirectory(Path.Combine(_data, "private"));
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { System, Administrators, EntraUser })
            security.AddAccessRule(Allow(sid, FileSystemRights.FullControl, all));
        folder.SetAccessControl(security);
        var child = new FileInfo(Path.Combine(folder.FullName, "secret.bin"));
        File.WriteAllText(child.FullName, "x");
        return (folder, child);
    }

    private void AddInheritOnlyWriteToTheDataFolder(WellKnownSidType group)
    {
        var folder = new DirectoryInfo(_data);
        var security = folder.GetAccessControl();
        security.AddAccessRule(Allow(new SecurityIdentifier(group, null), FileSystemRights.Modify,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly));
        folder.SetAccessControl(security);
    }

    private bool AnyoneElseCanWriteBelowTheDataFolder() =>
        new DirectoryInfo(_data).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(r => r.AccessControlType == AccessControlType.Allow &&
                      !r.IdentityReference.Equals(System) && !r.IdentityReference.Equals(Administrators) &&
                      r.FileSystemRights.HasFlag(FileSystemRights.WriteData));

    [Fact]
    public void SystemRunNeverWidensALockedFile()
    {
        var file = WriteLockedFileGrantingAnUnknownAccount();

        SystemRun(wasLocked: true, EntraUser);

        AssertAdministratorsOnly(file);
    }

    [Fact]
    public void SystemRunNeverWidensALockedFolder()
    {
        var (folder, child) = CreateLockedFolderGrantingAnUnknownAccount();

        SystemRun(wasLocked: true, EntraUser);

        AssertAdministratorsOnly(folder);
        UsersCanRead(Path.Combine("private", child.Name)).Should().BeFalse();
    }

    [Fact]
    public void InstallerNeverWidensALockedFile()
    {
        var file = WriteLockedFileGrantingAnUnknownAccount();

        RunInstallerLockdown();

        AssertAdministratorsOnly(file);
    }

    [Fact]
    public void InstallerNeverWidensALockedFolder()
    {
        var (folder, child) = CreateLockedFolderGrantingAnUnknownAccount();

        RunInstallerLockdown();

        AssertAdministratorsOnly(folder);
        UsersCanRead(Path.Combine("private", child.Name)).Should().BeFalse();
    }

    [Theory]
    [InlineData(WellKnownSidType.BuiltinUsersSid)]
    [InlineData(WellKnownSidType.WorldSid)]
    public void SystemRunReappliesTheFolderAclOverAnInheritOnlyWriteEntry(WellKnownSidType group)
    {
        AddInheritOnlyWriteToTheDataFolder(group);
        TrustedFile.WhyUntrusted(Path.Combine(_data, "config.yaml")).Should().NotBeNull();

        DataDirectoryGuard.Secure(_data, lockAcl: true, ownerOf: _ => System);

        AnyoneElseCanWriteBelowTheDataFolder().Should().BeFalse();
    }

    [Theory]
    [InlineData(WellKnownSidType.BuiltinUsersSid)]
    [InlineData(WellKnownSidType.WorldSid)]
    public void InstallerReappliesTheFolderAclOverAnInheritOnlyWriteEntry(WellKnownSidType group)
    {
        AddInheritOnlyWriteToTheDataFolder(group);

        RunInstallerLockdown();

        AnyoneElseCanWriteBelowTheDataFolder().Should().BeFalse();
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
