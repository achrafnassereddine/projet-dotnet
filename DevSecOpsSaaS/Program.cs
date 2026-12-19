using System.Security.Claims;
using System.Text;
using System.Text.Json.Nodes;
using DevSecOpsSaaS.Data;
using DevSecOpsSaaS.Models.Enums;
using DevSecOpsSaaS.Security;
using DevSecOpsSaaS.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using Swashbuckle.AspNetCore.SwaggerGen;

var builder = WebApplication.CreateBuilder(args);

// 1. Base de donnees SQL Server + Contexte Multi-Tenant
string connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("La chaine de connexion 'DefaultConnection' est introuvable.");

builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ContexteOrganisation>();

builder.Services.AddDbContext<DevSecOpsContext>((serviceProvider, options) =>
{
    options.UseSqlServer(connectionString);
});

// 2. Services metier, audit & securite
builder.Services.AddSingleton<JwtService>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddScoped<InvitationService>();
builder.Services.AddScoped<CleApiService>();
builder.Services.AddScoped<ScoringService>();
builder.Services.AddScoped<AlerteService>();
builder.Services.AddScoped<RapportService>();
builder.Services.AddHttpClient<INotificateur, TelegramNotifier>((sp, client) =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    var baseUrl = cfg["Telegram:BaseUrl"];
    if (!string.IsNullOrWhiteSpace(baseUrl))
    {
        client.BaseAddress = new Uri(baseUrl);
    }
    client.Timeout = TimeSpan.FromSeconds(10);
});

// 3. Authentification : Cookie HttpOnly JWT + Cle API Pipeline CI/CD
string jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("La cle 'Jwt:Key' est introuvable dans la configuration.");
string jwtIssuer = builder.Configuration["Jwt:Issuer"] ?? "DevSecOpsSaaS";
string jwtAudience = builder.Configuration["Jwt:Audience"] ?? "DevSecOpsSaaS.Client";

var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey));

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ValidateIssuer = true,
            ValidIssuer = jwtIssuer,
            ValidateAudience = true,
            ValidAudience = jwtAudience,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
            RoleClaimType = ClaimTypes.Role
        };

        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                string? authHeader = context.Request.Headers.Authorization.FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(authHeader)
                    && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    string bearerToken = authHeader["Bearer ".Length..].Trim();
                    if (!bearerToken.StartsWith("dso_live_", StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(bearerToken))
                    {
                        context.Token = bearerToken;
                        return Task.CompletedTask;
                    }
                }

                var jwtService = context.HttpContext.RequestServices.GetRequiredService<JwtService>();
                if (context.Request.Cookies.TryGetValue(jwtService.NomCookie, out string? cookieToken)
                    && !string.IsNullOrWhiteSpace(cookieToken))
                {
                    context.Token = cookieToken;
                }

                return Task.CompletedTask;
            },

            OnTokenValidated = context =>
            {
                if (context.Principal?.Identity is ClaimsIdentity identity)
                {
                    string? rawRole = identity.FindFirst(ClaimTypes.Role)?.Value
                        ?? identity.FindFirst("role")?.Value;

                    if (!string.IsNullOrWhiteSpace(rawRole)
                        && Enum.TryParse<RoleCode>(rawRole, ignoreCase: true, out RoleCode parsedRole))
                    {
                        string canonicalRole = parsedRole.ToString();

                        var existingRoleClaims = identity.FindAll(c =>
                            c.Type == identity.RoleClaimType ||
                            c.Type == ClaimTypes.Role ||
                            c.Type == "role").ToList();

                        foreach (var claim in existingRoleClaims)
                        {
                            identity.RemoveClaim(claim);
                        }

                        identity.AddClaim(new Claim(identity.RoleClaimType, canonicalRole));
                    }
                }

                return Task.CompletedTask;
            },

            OnChallenge = async context =>
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                {
                    context.HandleResponse();
                    if (!context.Response.HasStarted)
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        context.Response.ContentType = "application/json; charset=utf-8";
                        await context.Response.WriteAsJsonAsync(new
                        {
                            message = "Authentification requise ou session expir\u00E9e."
                        });
                    }
                    return;
                }

                context.HandleResponse();
                string returnUrl = Uri.EscapeDataString(
                    context.Request.Path + context.Request.QueryString);
                context.Response.Redirect($"/login?returnUrl={returnUrl}");
            },

            OnForbidden = async context =>
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                {
                    if (!context.Response.HasStarted)
                    {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        context.Response.ContentType = "application/json; charset=utf-8";
                        await context.Response.WriteAsJsonAsync(new
                        {
                            message = "Acc\u00E8s refus\u00E9 : droits insuffisants pour cette ressource."
                        });
                    }
                    return;
                }

                context.Response.Redirect("/access-denied");
            }
        };
    })
    .AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>("ApiKey", _ => { });

builder.Services.AddAuthorization();

// 4. API Controllers (SPA only) + Protection Anti-CSRF globale + Swagger / OpenAPI (Demo Day)
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "DevSecOpsSaaS - Demo API",
        Version = "v1",
        Description = "Demonstration live : payload pre-rempli pour modifier les chiffres le jour J et tester l'ingestion."
    });

    options.DocInclusionPredicate((_, apiDesc) =>
        apiDesc.RelativePath?.StartsWith("api/", StringComparison.OrdinalIgnoreCase) == true);

    options.TagActionsBy(apiDesc =>
    {
        if (apiDesc.ActionDescriptor is ControllerActionDescriptor cad)
        {
            return cad.ControllerName switch
            {
                "Rapports" => ["1 - Ingestion CI/CD"],
                "AuditProbe" => ["2 - Verification & Sonde"],
                _ => [cad.ControllerName]
            };
        }
        return ["API"];
    });

    options.SchemaFilter<DemoRapportSchemaFilter>();

    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "API Key",
        Description = "Cle pipeline projet (ex: dso_live_4_...)"
    });

    options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
    {
        [new OpenApiSecuritySchemeReference("Bearer", document)] = []
    });
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "DevSecOpsSaaS Demo API v1");
        options.RoutePrefix = "swagger";
        options.DefaultModelsExpandDepth(-1);
    });
}
else
{
    app.UseExceptionHandler(errorApp =>
    {
        errorApp.Run(async context =>
        {
            if (context.Request.Path.StartsWithSegments("/api"))
            {
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                context.Response.ContentType = "application/json; charset=utf-8";
                await context.Response.WriteAsJsonAsync(new { message = "Erreur interne du serveur." });
                return;
            }

            context.Response.Redirect("/");
        });
    });
    app.UseHsts();
}

// Security headers (CSP skipped on /swagger so Swagger UI inline assets work in Development)
var isDev = app.Environment.IsDevelopment();
var connectSrc = isDev ? "'self' ws: wss:" : "'self'";
var cspHeader =
    "default-src 'self'; " +
    "script-src 'self'; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
    "font-src 'self' https://fonts.gstatic.com data:; " +
    "img-src 'self' data: blob:; " +
    $"connect-src {connectSrc}; " +
    "frame-ancestors 'none'; " +
    "base-uri 'self'; " +
    "form-action 'self'; " +
    "object-src 'none'";

app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    headers["X-Frame-Options"] = "DENY";
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()";

    if (!context.Request.Path.StartsWithSegments("/swagger"))
    {
        headers["Content-Security-Policy"] = cspHeader;
    }

    await next();
});

static void ApplySpaCacheHeaders(Microsoft.AspNetCore.StaticFiles.StaticFileResponseContext ctx)
{
    var path = ctx.Context.Request.Path;
    if (path.StartsWithSegments("/assets"))
    {
        ctx.Context.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
    }
    else if (path.Value?.EndsWith(".html", StringComparison.OrdinalIgnoreCase) == true)
    {
        ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
        ctx.Context.Response.Headers.Pragma = "no-cache";
        ctx.Context.Response.Headers.Expires = "0";
    }
    else
    {
        ctx.Context.Response.Headers.CacheControl = "public, max-age=86400";
    }
}

app.UseHttpsRedirection();
app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ApplySpaCacheHeaders
});

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.MapFallback("/api/{**path}", context =>
{
    context.Response.StatusCode = StatusCodes.Status404NotFound;
    return context.Response.WriteAsJsonAsync(new { message = "Endpoint API introuvable." });
});

app.MapFallbackToFile("index.html", new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        ctx.Context.Response.Headers.CacheControl = "no-cache, no-store, must-revalidate";
        ctx.Context.Response.Headers.Pragma = "no-cache";
        ctx.Context.Response.Headers.Expires = "0";
    }
});

app.Run();

sealed class DemoRapportSchemaFilter : ISchemaFilter
{
    private const string DemoPayloadJson = """
        {
          "outil": "Trivy",
          "commitSha": "9f84c2d1e7b3a40519c8d2e6f4a1b7c9d0e2f3a4",
          "branche": "main",
          "numeroBuild": "BUILD-201",
          "vulnerabilites": [
            {
              "cveId": "CVE-2024-30105",
              "titre": "Unbounded recursion in Npgsql SSL/TLS renegotiation",
              "description": "Improper TLS renegotiation handling in Npgsql allows CPU or stack exhaustion on crafted renegotiation requests.",
              "fichier": "src/Gateway.Api/Gateway.Api.csproj",
              "ligne": 18,
              "package": "Npgsql",
              "recommandation": "Upgrade Npgsql to 8.0.3 or later",
              "scoreBrut": 7.5,
              "gravite": "Haute"
            },
            {
              "cveId": "CVE-2024-29041",
              "titre": "Information disclosure via improper cookie handling in Netty",
              "description": "Improper cookie header parsing in io.netty:netty-codec-http can expose session or header metadata under crafted requests.",
              "fichier": "infra/proxy/pom.xml",
              "ligne": 42,
              "package": "io.netty:netty-codec-http",
              "recommandation": "Upgrade io.netty:netty-codec-http to 4.1.108.Final or later",
              "scoreBrut": 6.1,
              "gravite": "Moyenne"
            },
            {
              "cveId": "SECRET-STRIPE-LIVE-001",
              "titre": "Stripe live secret key exposed in configuration template",
              "description": "A live Stripe secret API key pattern was detected in a tracked repository configuration file.",
              "fichier": "config/payments.staging.json",
              "ligne": 12,
              "package": "config/payments.staging.json",
              "recommandation": "Revoke the key in Stripe, move secrets to environment/vault variables, and scrub git history",
              "scoreBrut": 9.1,
              "gravite": "Critique"
            },
            {
              "cveId": "CWE-89-SQLI-014",
              "titre": "SQL injection from untrusted query parameter in ledger search",
              "description": "Untrusted request input is concatenated into a SQL query string without parameterization.",
              "fichier": "src/Ledger.Service/Repositories/TransactionRepository.cs",
              "ligne": 87,
              "package": "src/Ledger.Service/Repositories/TransactionRepository.cs",
              "recommandation": "Use parameterized SQL commands or Entity Framework Core LINQ queries",
              "scoreBrut": 8.6,
              "gravite": "Haute"
            }
          ]
        }
        """;

    public void Apply(IOpenApiSchema schema, SchemaFilterContext context)
    {
        if (context.Type.Name.Contains("Rapport", StringComparison.OrdinalIgnoreCase)
            && schema is OpenApiSchema concreteSchema)
        {
            concreteSchema.Examples = new List<JsonNode> { JsonNode.Parse(DemoPayloadJson)! };
        }
    }
}