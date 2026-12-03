namespace FamilySafety.Api.Infrastructure.Hosting;

/// <summary>
/// Proof that the host was built by the test factory (ADR-0005 decision 2). Only the test project registers an
/// instance; production code never constructs one (enforced by an IL architecture test). The constructor is
/// internal so the container cannot build it from a type-only registration, and configuration or environment
/// variables cannot stand in for it.
/// </summary>
internal sealed class TestHostMarker
{
    internal TestHostMarker()
    {
    }
}
