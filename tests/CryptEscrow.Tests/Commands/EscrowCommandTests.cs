using System.Net;
using System.Net.Http;
using CryptEscrow.Commands;
using CryptEscrow.Services;
using FluentAssertions;
using RichardSzalay.MockHttp;
using Xunit;

namespace CryptEscrow.Tests.Commands;

/// <summary>What <c>escrow</c> does when the local marker already names the current protector.</summary>
public class EscrowCommandTests
{
    private const string BaseUrl = "https://crypt.test";

    private static async Task<int?> CheckAsync(Action<MockedRequest> respond)
    {
        var mock = new MockHttpMessageHandler();
        respond(mock.When(HttpMethod.Get, $"{BaseUrl}/verify/SN-123/recovery_key/"));
        using var client = new CryptServerClient(BaseUrl, mock);

        return await EscrowCommand.CheckCachedEscrowAsync(client, "SN-123", "{cached-protector}");
    }

    [Fact]
    public async Task ServerConfirmsTheKey_ReportsAlreadyEscrowed() =>
        (await CheckAsync(r => r.Respond("application/json", """{"escrowed":true}""")))
            .Should().Be(ExitCodes.AlreadyEscrowed);

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.BadGateway)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task ServerCannotConfirmTheKey_SendsIt(HttpStatusCode status) =>
        (await CheckAsync(r => r.Respond(status))).Should().BeNull();

    [Fact]
    public async Task ServerUnreachable_SendsTheKey() =>
        (await CheckAsync(r => r.Throw(new HttpRequestException("no route to host")))).Should().BeNull();

    [Fact]
    public async Task RejectedCredentials_ExitWithAuthenticationError() =>
        (await CheckAsync(r => r.Respond(HttpStatusCode.Unauthorized)))
            .Should().Be(ExitCodes.AuthenticationError);
}
