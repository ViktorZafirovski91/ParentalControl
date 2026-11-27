using System.Net;

namespace FamilySafety.Api.Infrastructure.Network;

/// <summary>
/// The single client-address resolver (ADR-0001 M1), used by rate limiting and, when
/// <c>Audit:RecordClientInfo</c> is on, by audit rows and sessions. It reads <c>Connection.RemoteIpAddress</c>
/// after <see cref="ForwardedHeadersSetup"/> has run, so it is either the socket peer or the address a trusted
/// proxy reported; never a raw header. The value is personal data: store it only where allowed, never log it.
/// </summary>
public static class ClientAddress
{
    public static IPAddress? Resolve(HttpContext http) => Normalize(http.Connection.RemoteIpAddress);

    /// <summary>IPv4-mapped IPv6 (dual-stack sockets) becomes plain IPv4, so one client has one representation.</summary>
    public static IPAddress? Normalize(IPAddress? address) =>
        address is { IsIPv4MappedToIPv6: true } ? address.MapToIPv4() : address;
}
