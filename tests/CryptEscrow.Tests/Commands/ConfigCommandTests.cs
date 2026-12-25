using CryptEscrow.Commands;
using CryptEscrow.Tests.Fixtures;
using CryptEscrow.Tests.Services;
using FluentAssertions;
using Xunit;

namespace CryptEscrow.Tests.Commands;

/// <summary>What <c>config set</c> writes to the console.</summary>
[Collection(GlobalStateCollection.Name)]
public class ConfigCommandTests
{
    private static string Set(string key, string value)
    {
        var previous = Console.Out;
        using var output = new StringWriter();
        Console.SetOut(output);
        try
        {
            ConfigCommand.Set(key, value);
        }
        finally
        {
            Console.SetOut(previous);
        }
        return output.ToString();
    }

    [Theory]
    [InlineData("server.auth.api_key")]
    [InlineData("ApiKey")]
    public void ACredentialIsNotEchoed(string key)
    {
        using var reg = new TempRegistryKey();

        var output = Set(key, "example-api-key");

        output.Should().Contain($"Set {key} = ").And.NotContain("example-api-key");
        reg.GetSecret("ApiKey").Should().Be("example-api-key");
    }

    [Fact]
    public void AnOrdinaryValueIsEchoed()
    {
        using var reg = new TempRegistryKey();

        Set("server.url", "https://crypt.example.com").Should().Contain("https://crypt.example.com");
    }
}
