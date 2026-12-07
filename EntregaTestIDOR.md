# Entrega – Test automatizado anti-IDOR

## Consigna
Implementar, como mínimo, un caso de prueba automatizado que verifique que un usuario autenticado **no pueda acceder, consultar, modificar ni eliminar** recursos de otro usuario sin los permisos correspondientes (IDOR, *Insecure Direct Object Reference*).

## Enfoque
Son **tests de integración** con xUnit y `WebApplicationFactory<Program>`: levantan la API real en memoria, con todo el pipeline (autenticación, `[Authorize]`, `IAuthorizationService` y `DocumentAuthorizationHandler`), y le envían requests HTTP reales.

- Cada test usa una base InMemory **aislada**, así un DELETE de un test no afecta a los demás.
- Datos iniciales: **Doc 1** es de `alice` y es privado; **Doc 2** es de `alice` y está compartido en modo solo lectura con `bob`.
- No alcanza con revisar el código HTTP: además se consulta la base para confirmar que el documento **no se modificó ni se eliminó**.
- Se incluye un **control positivo** (el propietario sí puede operar) para descartar falsos positivos, como una API que deniega todo.

| Test | Atacante | Operación | Esperado |
|---|---|---|---|
| `OtroUsuario_NoPuedeLeer_DocumentoAjeno` | bob | GET doc 1 | 404, sin filtrar datos |
| `OtroUsuario_NoPuedeModificar_DocumentoAjeno` | bob | PUT doc 1 | 404 y doc sin cambios |
| `OtroUsuario_NoPuedeEliminar_DocumentoAjeno` | bob | DELETE doc 1 | 404 y doc sigue existiendo |
| `RecursoAjeno_EInexistente_SonIndistinguibles` | bob | GET 1 vs 9999 | misma respuesta (anti-enumeración) |
| `UsuarioConDocumentoCompartido_PuedeLeer_PeroNoModificarNiEliminar` | bob | GET/PUT/DELETE doc 2 | 200 / 403 / 403 |
| `Auditor_PuedeLeer_PeroNoModificarNiEliminar` | carol (Auditor) | GET/PUT/DELETE doc 1 | 200 / 403 / 403 |
| `UsuarioNoAutenticado_RecibeUnauthorized` | anónimo | GET doc 1 | 401 |
| `Propietario_PuedeLeerModificarYEliminar` | alice | GET/PUT/DELETE doc 1 | 200 / 204 / 204 (control) |

**Verificación de que el test detecta IDOR:** se forzó temporalmente `allowed = true` en el handler (autorización desactivada) y **6 de los 8 tests fallaron**. Con el handler correcto pasan los 8.

## Ejecución
```bash
cd DocumentsApi.Tests
dotnet test --logger "console;verbosity=normal"
```

Resultado:
```
Passed!  - Failed: 0, Passed: 8, Skipped: 0, Total: 8 - DocumentsApi.Tests.dll (net10.0)
```

> Captura de ejecución Test.png

## Cambio en la API
En `DocumentsApi/Program.cs` se agregó al final, para que `WebApplicationFactory` pueda referenciar la clase:
```csharp
public partial class Program { }
```

## DocumentsApi.Tests/DocumentsApi.Tests.csproj
```xml
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <IsPackable>false</IsPackable>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="coverlet.collector" Version="6.0.4" />
    <PackageReference Include="Microsoft.AspNetCore.Mvc.Testing" Version="10.0.15" />
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.14.1" />
    <PackageReference Include="xunit" Version="2.9.3" />
    <PackageReference Include="xunit.runner.visualstudio" Version="3.1.4" />
  </ItemGroup>

  <ItemGroup>
    <Using Include="Xunit" />
  </ItemGroup>

  <ItemGroup>
    <ProjectReference Include="..\DocumentsApi\DocumentsApi.csproj" />
  </ItemGroup>

</Project>```

## DocumentsApi.Tests/IdorProtectionTests.cs
```csharp
using System.Net;
using System.Net.Http.Json;
using DocumentsApi.Data;
using DocumentsApi.Models;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace DocumentsApi.Tests;

/// <summary>
/// Levanta la API real en memoria con una base de datos aislada por test.
/// Datos iniciales (sembrados por Program.cs):
///   Doc 1 -> propietaria "alice", privado.
///   Doc 2 -> propietaria "alice", compartido (solo lectura) con "bob".
/// </summary>
public class DocumentsApiFactory : WebApplicationFactory<Program>
{
    private readonly string _dbName = $"idor-tests-{Guid.NewGuid()}";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureTestServices(services =>
        {
            // Reemplaza la base compartida "Documents" por una exclusiva de este test.
            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<IDbContextOptionsConfiguration<AppDbContext>>();
            services.AddDbContext<AppDbContext>(opt => opt.UseInMemoryDatabase(_dbName));
        });
    }

    public HttpClient CreateClientAs(string? userId, params string[] roles)
    {
        var client = CreateClient();
        if (userId is not null)
            client.DefaultRequestHeaders.Add("X-User-Id", userId);
        if (roles.Length > 0)
            client.DefaultRequestHeaders.Add("X-User-Roles", string.Join(',', roles));
        return client;
    }

    public async Task<Document?> GetDocumentFromDbAsync(int id)
    {
        using var scope = Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        return await db.Documents.AsNoTracking().FirstOrDefaultAsync(d => d.Id == id);
    }
}

internal static class ServiceCollectionExtensions
{
    public static void RemoveAll<T>(this IServiceCollection services)
    {
        foreach (var d in services.Where(d => d.ServiceType == typeof(T)).ToList())
            services.Remove(d);
    }
}

/// <summary>
/// Tests automatizados contra IDOR (Insecure Direct Object Reference):
/// un usuario autenticado NO debe poder consultar, modificar ni eliminar
/// recursos de otro usuario cambiando simplemente el Id en la URL.
/// </summary>
public class IdorProtectionTests : IDisposable
{
    private const int AlicePrivateDocId = 1;
    private const int AliceDocSharedWithBobId = 2;

    private readonly DocumentsApiFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    // ---------------------------------------------------------------
    // Caso principal: Bob (autenticado) ataca el documento privado de Alice
    // ---------------------------------------------------------------

    [Fact]
    public async Task OtroUsuario_NoPuedeLeer_DocumentoAjeno()
    {
        var bob = _factory.CreateClientAs("bob");

        var response = await bob.GetAsync($"/api/documents/{AlicePrivateDocId}");

        // 404 (y no 403) para no revelar siquiera que el recurso existe.
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Privado", body);
        Assert.DoesNotContain("Doc de Alice", body);
    }

    [Fact]
    public async Task OtroUsuario_NoPuedeModificar_DocumentoAjeno()
    {
        var bob = _factory.CreateClientAs("bob");

        var response = await bob.PutAsJsonAsync(
            $"/api/documents/{AlicePrivateDocId}",
            new UpdateDocumentRequest("hackeado", "hackeado"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);

        // Verificación del efecto: el documento en la base NO cambió.
        var doc = await _factory.GetDocumentFromDbAsync(AlicePrivateDocId);
        Assert.NotNull(doc);
        Assert.Equal("Doc de Alice", doc.Title);
        Assert.Equal("Privado", doc.Content);
        Assert.Equal("alice", doc.OwnerId);
    }

    [Fact]
    public async Task OtroUsuario_NoPuedeEliminar_DocumentoAjeno()
    {
        var bob = _factory.CreateClientAs("bob");

        var response = await bob.DeleteAsync($"/api/documents/{AlicePrivateDocId}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);

        // Verificación del efecto: el documento sigue existiendo.
        Assert.NotNull(await _factory.GetDocumentFromDbAsync(AlicePrivateDocId));
    }

    [Fact]
    public async Task RecursoAjeno_EInexistente_SonIndistinguibles()
    {
        // Anti-enumeración: un atacante no puede distinguir "no es tuyo" de "no existe".
        var bob = _factory.CreateClientAs("bob");

        var ajeno = await bob.GetAsync($"/api/documents/{AlicePrivateDocId}");
        var inexistente = await bob.GetAsync("/api/documents/9999");

        Assert.Equal(inexistente.StatusCode, ajeno.StatusCode);
    }

    // ---------------------------------------------------------------
    // Permisos parciales: tener permiso de lectura NO implica escritura
    // ---------------------------------------------------------------

    [Fact]
    public async Task UsuarioConDocumentoCompartido_PuedeLeer_PeroNoModificarNiEliminar()
    {
        var bob = _factory.CreateClientAs("bob");
        var url = $"/api/documents/{AliceDocSharedWithBobId}";

        Assert.Equal(HttpStatusCode.OK, (await bob.GetAsync(url)).StatusCode);

        var put = await bob.PutAsJsonAsync(url, new UpdateDocumentRequest("hackeado", "hackeado"));
        var delete = await bob.DeleteAsync(url);

        Assert.Equal(HttpStatusCode.Forbidden, put.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, delete.StatusCode);

        var doc = await _factory.GetDocumentFromDbAsync(AliceDocSharedWithBobId);
        Assert.NotNull(doc);
        Assert.Equal("Doc compartido", doc.Title);
    }

    [Fact]
    public async Task Auditor_PuedeLeer_PeroNoModificarNiEliminar()
    {
        var auditor = _factory.CreateClientAs("carol", "Auditor");
        var url = $"/api/documents/{AlicePrivateDocId}";

        Assert.Equal(HttpStatusCode.OK, (await auditor.GetAsync(url)).StatusCode);

        var put = await auditor.PutAsJsonAsync(url, new UpdateDocumentRequest("x", "x"));
        var delete = await auditor.DeleteAsync(url);

        Assert.Equal(HttpStatusCode.Forbidden, put.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, delete.StatusCode);

        var doc = await _factory.GetDocumentFromDbAsync(AlicePrivateDocId);
        Assert.NotNull(doc);
        Assert.Equal("Doc de Alice", doc.Title);
    }

    [Fact]
    public async Task UsuarioNoAutenticado_RecibeUnauthorized()
    {
        var anonimo = _factory.CreateClientAs(null);

        var response = await anonimo.GetAsync($"/api/documents/{AlicePrivateDocId}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // ---------------------------------------------------------------
    // Control positivo: el propietario SÍ puede operar.
    // Evita falsos positivos (p. ej. una API que deniega todo).
    // ---------------------------------------------------------------

    [Fact]
    public async Task Propietario_PuedeLeerModificarYEliminar()
    {
        var alice = _factory.CreateClientAs("alice");
        var url = $"/api/documents/{AlicePrivateDocId}";

        Assert.Equal(HttpStatusCode.OK, (await alice.GetAsync(url)).StatusCode);

        var put = await alice.PutAsJsonAsync(url, new UpdateDocumentRequest("Nuevo", "Contenido"));
        Assert.Equal(HttpStatusCode.NoContent, put.StatusCode);
        Assert.Equal("Nuevo", (await _factory.GetDocumentFromDbAsync(AlicePrivateDocId))!.Title);

        var delete = await alice.DeleteAsync(url);
        Assert.Equal(HttpStatusCode.NoContent, delete.StatusCode);
        Assert.Null(await _factory.GetDocumentFromDbAsync(AlicePrivateDocId));
    }
}
```
