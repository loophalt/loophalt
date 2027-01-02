// Fixture: clean C# GraphQL introspection — the scanner must report ZERO GQL003 findings here.
using HotChocolate;
using Microsoft.AspNetCore.Builder;

public class GraphQLConfigClean
{
    // GQL003-safe: gated behind IsDevelopment()
    public void ConfigureGated(WebApplication app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment())
        {
            app.MapGraphQL().AllowIntrospection(); // GQL003-safe: dev only
        }
    }

    // GQL003-safe: else-branch of negated check
    public void ConfigureNegatedElse(WebApplication app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.MapGraphQL().DisableIntrospection();
        }
        else
        {
            app.MapGraphQL().AllowIntrospection(); // GQL003-safe: else of negated check
        }
    }

    // GQL003-safe: AllowIntrospection = false
    public void ConfigurePropertyFalse()
    {
        var options = new GraphQLServerOptions { AllowIntrospection = false }; // GQL003-safe
    }

    // GQL003-safe: commented out
    // app.MapGraphQL().AllowIntrospection(); // GQL003-safe: commented out

    // GQL003-safe: named only in a string
    var s = "app.MapGraphQL().AllowIntrospection()"; // GQL003-safe: string literal

    // No introspection call at all
    public void NoIntrospection(WebApplication app)
    {
        app.MapGraphQL(); // GQL003-safe: no introspection enabled
    }
}
