namespace Autheris.Application.Usage;

using System;
using Autheris.Domain.Common;

public readonly record struct UsageGrantSeriesKey(
    DateOnly DayUtc,
    string GrantId,
    string DataSource,
    string TableId);
