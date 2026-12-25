using CryptEscrow.Services;
using FluentAssertions;
using Xunit;

namespace CryptEscrow.Tests.Services;

public class BitLockerServiceTests
{
    [Fact]
    public async Task RemoveProtectorAsync_WhenRemovalFails_ReturnsFalse()
    {
        // A volume and protector that do not exist, so nothing can be removed.
        var removed = await new BitLockerService().RemoveProtectorAsync(
            "?:", "{00000000-0000-0000-0000-000000000000}");

        removed.Should().BeFalse();
    }
}
