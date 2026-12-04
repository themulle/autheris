namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Services;
using Shouldly;
using Xunit;

public sealed class OpenApiOperationSchemaResolverTests
{
    private static OpenApiDocumentResolution ResolveJson(string json, string? sourceLabel = null)
    {
        using var doc = JsonDocument.Parse(json);
        return OpenApiOperationSchemaResolver.Resolve(doc.RootElement, "OpenApi", sourceLabel);
    }

    [Fact]
    public void ArrayResponseItemRef_ResolvesDtoSchemaToGetOperationPath()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Devices API", "version": "1.0.0" },
          "paths": {
            "/api/devices": {
              "get": {
                "responses": {
                  "200": {
                    "description": "Device list",
                    "content": {
                      "application/json": {
                        "schema": {
                          "type": "array",
                          "items": { "$ref": "#/components/schemas/DeviceDto" }
                        }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" },
                  "serial": { "type": "string" }
                }
              }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Count.ShouldBe(1);
        res.ResolvedSchemas[0].SchemaName.ShouldBe("DeviceDto");
        res.ResolvedSchemas[0].PathTemplate.ShouldBe("/api/devices");
        res.SkippedSchemas.ShouldBeEmpty();
    }

    [Fact]
    public void NestedDto_Enum_AndPostOnlySchema_AreSkippedWithReasons()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Fleet API", "version": "1.0.0" },
          "paths": {
            "/api/devices": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": {
                          "type": "array",
                          "items": { "$ref": "#/components/schemas/DeviceDto" }
                        }
                      }
                    }
                  }
                }
              },
              "post": {
                "requestBody": {
                  "content": {
                    "application/json": {
                      "schema": { "$ref": "#/components/schemas/CreateDeviceRequest" }
                    }
                  }
                },
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "$ref": "#/components/schemas/CreateDeviceResponse" }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "properties": {
                  "id": { "type": "string" },
                  "location": { "$ref": "#/components/schemas/AddressDto" },
                  "status": { "$ref": "#/components/schemas/DeviceStatus" }
                }
              },
              "AddressDto": {
                "type": "object",
                "properties": {
                  "street": { "type": "string" },
                  "city": { "type": "string" }
                }
              },
              "DeviceStatus": {
                "type": "string",
                "enum": ["ACTIVE", "DECOMMISSIONED"]
              },
              "CreateDeviceRequest": {
                "type": "object",
                "properties": { "name": { "type": "string" } }
              },
              "CreateDeviceResponse": {
                "type": "object",
                "properties": { "createdId": { "type": "string" } }
              }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Select(s => s.SchemaName).ShouldBe(["DeviceDto"]);
        res.ResolvedSchemas[0].PathTemplate.ShouldBe("/api/devices");

        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(
            ["addressdto", "devicestatus", "createdevicerequest", "createdeviceresponse"],
            ignoreOrder: true);
        res.Warnings.ShouldContain(w => w.Contains("AddressDto", StringComparison.Ordinal) && w.Contains("GET 200", StringComparison.Ordinal));
        res.Warnings.ShouldContain(w => w.Contains("DeviceStatus", StringComparison.Ordinal) && w.Contains("GET 200", StringComparison.Ordinal));
        res.Warnings.ShouldContain(w => w.Contains("CreateDeviceRequest", StringComparison.Ordinal));
        res.Warnings.ShouldContain(w => w.Contains("CreateDeviceResponse", StringComparison.Ordinal));
    }

    [Fact]
    public void Swagger20_DefinitionsAndDirectOrArrayResponseSchema_Resolved()
    {
        const string spec = """
        {
          "swagger": "2.0",
          "info": { "title": "Legacy Devices", "version": "1.0" },
          "host": "devices.example.com",
          "paths": {
            "/v2/devices": {
              "get": {
                "responses": {
                  "200": {
                    "description": "ok",
                    "schema": {
                      "type": "array",
                      "items": { "$ref": "#/definitions/DeviceDto" }
                    }
                  }
                }
              }
            },
            "/v2/health": {
              "get": {
                "responses": {
                  "200": {
                    "description": "ok",
                    "schema": { "$ref": "#/definitions/HealthDto" }
                  }
                }
              }
            }
          },
          "definitions": {
            "DeviceDto": {
              "type": "object",
              "properties": { "id": { "type": "string" } }
            },
            "HealthDto": {
              "type": "object",
              "properties": { "ok": { "type": "boolean" } }
            },
            "NestedMeta": {
              "type": "object",
              "properties": { "version": { "type": "string" } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Count.ShouldBe(2);
        res.ResolvedSchemas.Single(s => s.SchemaName == "DeviceDto").PathTemplate.ShouldBe("/v2/devices");
        res.ResolvedSchemas.Single(s => s.SchemaName == "HealthDto").PathTemplate.ShouldBe("/v2/health");
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["nestedmeta"]);
    }

    [Fact]
    public void SameLastPathSegment_DistinctSchemas_DoNotOverwriteEachOther()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Tags API", "version": "1.0.0" },
          "paths": {
            "/devices/tags": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceTagDto" } }
                      }
                    }
                  }
                }
              }
            },
            "/devices/{id}/tags": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceScopedTagDto" } }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceTagDto": { "type": "object", "properties": { "tag": { "type": "string" } } },
              "DeviceScopedTagDto": { "type": "object", "properties": { "tag": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.ResolvedSchemas.Count.ShouldBe(2);
        res.ResolvedSchemas.Single(s => s.SchemaName == "DeviceTagDto").PathTemplate.ShouldBe("/devices/tags");
        res.ResolvedSchemas.Single(s => s.SchemaName == "DeviceScopedTagDto").PathTemplate.ShouldBe("/devices/{id}/tags");
        res.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public void MultipleGetOperations_SameSchema_PrefersUniqueParameterlessPath_RegardlessOfOrder()
    {
        const string parameterizedFirst = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Devices API", "version": "1.0.0" },
          "paths": {
            "/devices/{id}": {
              "get": {
                "responses": {
                  "200": {
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DeviceDto" } } }
                  }
                }
              }
            },
            "/devices": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceDto" } }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": { "type": "object", "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(parameterizedFirst);

        res.ResolvedSchemas.Count.ShouldBe(1);
        res.ResolvedSchemas[0].PathTemplate.ShouldBe("/devices");
        res.Warnings.ShouldContain(w => w.Contains("multiple GET 200", StringComparison.Ordinal) && w.Contains("/devices", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("/jobs/{id}/tasks", "/devices/{id}/history/tasks")]
    [InlineData("/v1/tasks", "/v2/tasks")]
    public void MultipleGetOperations_SameSchema_Ambiguous_IsSkippedWithWarning(string path1, string path2)
    {
        var spec = $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Tasks API", "version": "1.0.0" },
          "paths": {
            "{{path1}}": {
              "get": {
                "responses": {
                  "200": {
                    "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/TaskDto" } } } }
                  }
                }
              }
            },
            "{{path2}}": {
              "get": {
                "responses": {
                  "200": {
                    "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/TaskDto" } } } }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "TaskDto": { "type": "object", "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.ShouldBeEmpty();
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["taskdto"]);
        res.Warnings.ShouldContain(w =>
            w.Contains("TaskDto", StringComparison.Ordinal) &&
            w.Contains(path1, StringComparison.Ordinal) &&
            w.Contains(path2, StringComparison.Ordinal));
    }

    [Fact]
    public void MediaTypes_Aliases_AllOf_NullableOneOf_AndPointerUnescape_AreResolved()
    {
        const string spec = """
        {
          "openapi": "3.1.0",
          "info": { "title": "Wrappers API", "version": "1.0.0" },
          "paths": {
            "/api/charset": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json; charset=utf-8": {
                        "schema": { "$ref": "#/components/schemas/CharsetDto" }
                      }
                    }
                  }
                }
              }
            },
            "/api/hal": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/hal+json": {
                        "schema": { "$ref": "#/components/schemas/HalList" }
                      }
                    }
                  }
                }
              }
            },
            "/api/wildcard": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "*/*": {
                        "schema": { "allOf": [ { "$ref": "#/components/schemas/AllOfDto" } ] }
                      }
                    }
                  }
                }
              }
            },
            "/api/nullable": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "anyOf": [ { "$ref": "#/components/schemas/Nullable~1Dto~0V1" }, { "type": "null" } ] }
                      }
                    }
                  }
                }
              }
            },
            "/api/reusable-resp": {
              "get": {
                "responses": {
                  "200": { "$ref": "#/components/responses/SharedItems" }
                }
              }
            }
          },
          "components": {
            "responses": {
              "SharedItems": {
                "description": "Shared response",
                "content": {
                  "application/json": {
                    "schema": { "$ref": "#/components/schemas/SharedDto" }
                  }
                }
              }
            },
            "schemas": {
              "CharsetDto": { "type": "object", "properties": { "id": { "type": "string" } } },
              "HalList": { "type": "array", "items": { "$ref": "#/components/schemas/HalItemDto" } },
              "HalItemDto": { "type": "object", "properties": { "id": { "type": "string" } } },
              "AllOfDto": { "type": "object", "properties": { "id": { "type": "string" } } },
              "Nullable/Dto~V1": { "type": "object", "properties": { "id": { "type": "string" } } },
              "SharedDto": { "type": "object", "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Count.ShouldBe(5);
        res.ResolvedSchemas.Single(s => s.SchemaName == "CharsetDto").PathTemplate.ShouldBe("/api/charset");
        res.ResolvedSchemas.Single(s => s.SchemaName == "HalItemDto").PathTemplate.ShouldBe("/api/hal");
        res.ResolvedSchemas.Single(s => s.SchemaName == "AllOfDto").PathTemplate.ShouldBe("/api/wildcard");
        res.ResolvedSchemas.Single(s => s.SchemaName == "Nullable/Dto~V1").PathTemplate.ShouldBe("/api/nullable");
        res.ResolvedSchemas.Single(s => s.SchemaName == "SharedDto").PathTemplate.ShouldBe("/api/reusable-resp");
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["hallist"]);
    }

    [Fact]
    public void ValidAutherisPathExtension_DisambiguatesAmbiguousGetAndOverridesPath()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Override API", "version": "1.0.0" },
          "paths": {
            "/v1/devices": {
              "get": {
                "responses": {
                  "200": { "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceDto" } } } } }
                }
              }
            },
            "/v2/devices": {
              "get": {
                "responses": {
                  "200": { "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceDto" } } } } }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "x-autheris-path": "/v2/devices",
                "properties": { "id": { "type": "string" } }
              },
              "CustomAuditDto": {
                "type": "object",
                "x-autheris-path": "/internal/audit-events",
                "properties": { "eventId": { "type": "string" } }
              }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Count.ShouldBe(2);
        res.ResolvedSchemas.Single(s => s.SchemaName == "DeviceDto").PathTemplate.ShouldBe("/v2/devices");
        res.ResolvedSchemas.Single(s => s.SchemaName == "CustomAuditDto").PathTemplate.ShouldBe("/internal/audit-events");
        res.Warnings.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("")]
    [InlineData("api/devices")]
    [InlineData("//evil.example/devices")]
    [InlineData("https://evil.example/devices")]
    [InlineData("/https://evil.example/devices")]
    [InlineData("/https:evil.example")]
    [InlineData("/api/../secret")]
    [InlineData("/api/%2e%2e/secret")]
    [InlineData("/api/./secret")]
    [InlineData("/api\\secret")]
    [InlineData("/api/devices#fragment")]
    [InlineData("/api/devices@evil.example")]
    [InlineData("/api/devices with space")]
    [InlineData("/api/devices\nHost:evil")]
    public void SEC_UnsafeAutherisPathOverride_IsRejectedFailClosed(string badPath)
    {
        var escaped = JsonSerializer.Serialize(badPath);
        var spec = $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Bad Override API", "version": "1.0.0" },
          "paths": {
            "/api/devices": {
              "get": {
                "responses": {
                  "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DeviceDto" } } } }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "x-autheris-path": {{escaped}},
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.ResolvedSchemas.ShouldBeEmpty();
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["devicedto"]);
        res.Warnings.ShouldContain(w => w.Contains("x-autheris-path", StringComparison.Ordinal));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("//evil.example/devices")]
    [InlineData("https://evil.example/devices")]
    [InlineData("/api/../secret")]
    [InlineData("/api\\secret")]
    public void SEC_UnsafeDocumentOperationPath_IsRejectedWithWarning(string unsafePath)
    {
        var escaped = JsonSerializer.Serialize(unsafePath);
        var spec = $$"""
        {
          "openapi": "3.0.3",
          "info": { "title": "Bad Path API", "version": "1.0.0" },
          "paths": {
            {{escaped}}: {
              "get": {
                "responses": {
                  "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/DeviceDto" } } } }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": {
                "type": "object",
                "properties": { "id": { "type": "string" } }
              }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeFalse();
        res.Warnings.ShouldContain(w => w.Contains("Skipped invalid path", StringComparison.Ordinal));
        res.ResolvedSchemas.ShouldAllBe(s => s.PathTemplate != unsafePath);
    }

    [Fact]
    public void LegacyFallbackMode_LastSegmentCollision_PrefersParameterlessDeterministically()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Legacy Collision API", "version": "1.0.0" },
          "paths": {
            "/devices/tags": { "get": { "summary": "All tags" } },
            "/devices/{id}/tags": { "get": { "summary": "Device tags" } }
          },
          "components": {
            "schemas": {
              "Tag": { "type": "object", "properties": { "name": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeFalse();
        res.ResolvedSchemas.Count.ShouldBe(1);
        res.ResolvedSchemas[0].PathTemplate.ShouldBe("/devices/tags");
        res.Warnings.ShouldContain(w => w.Contains("last segment 'tags'", StringComparison.Ordinal));
    }

    [Fact]
    public void LegacyFallbackMode_AmbiguousLastSegmentCollision_SkipsTableWithWarning()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Legacy Ambiguous API", "version": "1.0.0" },
          "paths": {
            "/jobs/{id}/tasks": { "get": { "summary": "Job tasks" } },
            "/devices/{id}/history/tasks": { "get": { "summary": "Device history tasks" } }
          },
          "components": {
            "schemas": {
              "Task": { "type": "object", "properties": { "id": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeFalse();
        res.ResolvedSchemas.ShouldBeEmpty();
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["task"]);
        res.Warnings.ShouldContain(w => w.Contains("ambiguous GET paths", StringComparison.Ordinal) && w.Contains("Task", StringComparison.Ordinal));
    }

    [Fact]
    public void OperationDrivenSpec_UnreferencedSchema_ProducesWarningAndNoTable_NoSyntheticFallback()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Devices API", "version": "1.0.0" },
          "paths": {
            "/api/devices": {
              "get": {
                "responses": {
                  "200": {
                    "content": {
                      "application/json": {
                        "schema": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceDto" } }
                      }
                    }
                  }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "DeviceDto": { "type": "object", "properties": { "id": { "type": "string" } } },
              "OrphanDto": { "type": "object", "properties": { "code": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeTrue();
        res.ResolvedSchemas.Select(s => s.SchemaName).ShouldBe(["DeviceDto"]);
        res.SkippedSchemas.Select(s => s.TableName).ShouldBe(["orphandto"]);
        res.Warnings.ShouldContain(w => w.Contains("OrphanDto", StringComparison.Ordinal) && w.Contains("no matching GET 200 operation", StringComparison.Ordinal));
    }

    [Fact]
    public void LegacyFallback_PreservedWhenGet200HasNoSchemaRef()
    {
        const string spec = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Minimal API", "version": "1.0.0" },
          "paths": {
            "/api/orders": {
              "get": {
                "responses": {
                  "200": { "description": "ok" }
                }
              }
            }
          },
          "components": {
            "schemas": {
              "Order": { "type": "object", "properties": { "id": { "type": "string" } } },
              "FallbackOnly": { "type": "object", "properties": { "x": { "type": "string" } } }
            }
          }
        }
        """;

        var res = ResolveJson(spec);

        res.IsOperationDriven.ShouldBeFalse();
        res.ResolvedSchemas.Single(s => s.SchemaName == "Order").PathTemplate.ShouldBe("/api/orders");
        res.ResolvedSchemas.Single(s => s.SchemaName == "FallbackOnly").PathTemplate.ShouldBe("/fallbackonly");
    }
}
