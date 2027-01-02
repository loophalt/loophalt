// Fixture: vulnerable C# GraphQL introspection (intentionally insecure — scanner must flag)
// HotChocolate .AllowIntrospection() / AllowIntrospection = true must be gated on dev.
using HotChocolate;
using Microsoft.AspNetCore.Builder;

public class GraphQLConfig
{
    // GQL003: unconditional .AllowIntrospection()
    public void ConfigureUnconditional(WebApplication app)
    {
        app.MapGraphQL().AllowIntrospection(); // GQL003
    }

    // GQL003: AllowIntrospection = true (property assignment)
    public void ConfigurePropertyTrue()
    {
        var options = new GraphQLServerOptions { AllowIntrospection = true }; // GQL003
    }

    // GQL003: multiline AllowIntrospection = true
    public void ConfigureMultiline()
    {
        var opts = new GraphQLServerOptions
        {
            AllowIntrospection = true
        }; // GQL003
    }

    // Safe: gated behind IsDevelopment()
    public void ConfigureGated(WebApplication app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment())
        {
            app.MapGraphQL().AllowIntrospection(); // GQL003-safe: dev only
        }
    }

    // Safe: else-branch of negated check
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

    // Safe: AllowIntrospection = false
    public void ConfigurePropertyFalse()
    {
        var options = new GraphQLServerOptions { AllowIntrospection = false }; // GQL003-safe
    }

    // Safe: commented out
    // app.MapGraphQL().AllowIntrospection(); // GQL003-safe: commented out

    // Safe: named only in a string
    var s = "app.MapGraphQL().AllowIntrospection()"; // GQL003-safe: string literal
}
