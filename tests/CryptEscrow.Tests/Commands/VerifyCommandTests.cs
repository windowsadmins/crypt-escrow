using System.Net;
using System.Net.Sockets;
using CryptEscrow.Commands;
using CryptEscrow.Tests.Services;
using FluentAssertions;
using Xunit;

namespace CryptEscrow.Tests.Commands;

/// <summary>The exit codes <c>verify</c> documents, against a loopback server.</summary>
[Collection(GlobalStateCollection.Name)]
public class VerifyCommandTests
{
    private static async Task<int> VerifyAgainstAsync(string status)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}";

        var server = Task.Run(async () =>
        {
            using var connection = await listener.AcceptTcpClientAsync();
            var stream = connection.GetStream();
            _ = await stream.ReadAsync(new byte[4096]);
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        });

        var exit = await VerifyCommand.ExecuteAsync(url, "C:", skipCert: false);
        await server;
        return exit;
    }

    [Theory]
    [InlineData("401 Unauthorized")]
    [InlineData("403 Forbidden")]
    public async Task RejectedCredentialsExitWithAuthenticationError(string status) =>
        (await VerifyAgainstAsync(status)).Should().Be(ExitCodes.AuthenticationError);

    [Fact]
    public async Task ServerErrorExitsWithNetworkError() =>
        (await VerifyAgainstAsync("500 Internal Server Error")).Should().Be(ExitCodes.NetworkError);
}
