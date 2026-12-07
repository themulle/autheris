namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;

/// <summary>A pending assignment together with its profile (the inbox needs the profile to evaluate the decider).</summary>
public sealed record PendingAccessProfileAssignment(AccessProfile Profile, AccessProfileAssignment Assignment);

/// <summary>One page of pending assignments; <see cref="HasMore"/> is true when more exist than were returned.</summary>
public sealed record PendingAccessProfileAssignmentPage(IReadOnlyList<PendingAccessProfileAssignment> Items, bool HasMore);

/// <summary>The keyset position of a pending assignment (newest first, then id ascending); the next page holds the rows strictly after it.</summary>
public readonly record struct PendingAssignmentKey(DateTimeOffset AssignedAt, Guid AssignmentId);
