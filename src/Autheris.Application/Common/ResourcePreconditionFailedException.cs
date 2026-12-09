namespace Autheris.Application.Common;

/// <summary>The <c>If-Match</c> precondition of a write did not match the current state of the resource; nothing was written.</summary>
public sealed class ResourcePreconditionFailedException : Exception
{
    public ResourcePreconditionFailedException()
        : base("The resource was changed in the meantime.")
    {
    }
}
