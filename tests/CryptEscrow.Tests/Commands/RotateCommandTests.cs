using System.Net;
using CryptEscrow.Commands;
using CryptEscrow.Services;
using CryptEscrow.Tests.Services;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace CryptEscrow.Tests.Commands;

/// <summary>The exit codes <c>rotate</c> documents for the server's answers.</summary>
[Collection(GlobalStateCollection.Name)]
public class RotateCommandTests
{
    private const string BaseUrl = "https://crypt.example.com";

    private static async Task<int?> SendAsync(HttpStatusCode status)
    {
        var mock = new MockHttpMessageHandler();
        mock.When(HttpMethod.Post, $"{BaseUrl}/checkin/").Respond(status);
        using var client = new CryptServerClient(BaseUrl, mock);

        return await RotateCommand.SendNewKeyAsync(client, new CheckinRequest
        {
            Serial = "SN-123",
            RecoveryPassword = "000000",
            Username = "user",
            MachineName = "machine"
        });
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task RejectedCredentials_ExitWithAuthenticationError(HttpStatusCode status) =>
        (await SendAsync(status)).Should().Be(ExitCodes.AuthenticationError);
}
