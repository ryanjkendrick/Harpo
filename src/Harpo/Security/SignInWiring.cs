using Harpo.Services;

namespace Harpo.Security;

/// <summary>Which of the authenticators does which job, for each way a site can be set up.</summary>
public static class SignInWiring
{
    public static IServiceCollection AddSignInMethods(this IServiceCollection services, SignInMethods methods)
    {
        if (methods.Development)
        {
            services.Use<DevAuthenticator>();
        }
        else if (methods is { Directory: true, LocalAccounts: true })
        {
            services.AddSingleton<LocalAuthenticator>();
            services.AddSingleton<LdapAuthenticator>();
            services.Use<DirectoryAndLocalAuthenticator<LdapAuthenticator>>();
            if (methods.ProofOnly)
            {
                services.AddSingleton<IAuthenticator>(sp => sp.GetRequiredService<LocalAuthenticator>()); // the last one counts
            }
        }
        else if (methods.Directory)
        {
            services.Use<LdapAuthenticator>();
            if (methods.ProofOnly)
            {
                services.AddSingleton<IAuthenticator, NoPasswords>();
            }
        }
        else if (methods is { Provider: true, LocalAccounts: true })
        {
            // Passwords are for local accounts only, but the names of others are not known to be wrong.
            services.Use<LocalAuthenticator>();
            services.AddSingleton<NoPasswords>();
            services.AddSingleton<DirectoryAndLocalAuthenticator<NoPasswords>>();
            services.AddSingleton<IDirectory>(sp => sp.GetRequiredService<DirectoryAndLocalAuthenticator<NoPasswords>>());
        }
        else if (methods.LocalAccounts)
        {
            services.Use<LocalAuthenticator>();
        }
        else
        {
            services.Use<NoPasswords>(); // everybody comes from the provider
        }
        return services;
    }

    /// <summary>
    /// One instance does all three jobs: checking passwords, re-checking people who are signed in,
    /// and looking up the accounts group admins add.
    /// </summary>
    private static void Use<T>(this IServiceCollection services) where T : class, IAuthenticator, IAccountStatus, IDirectory
    {
        services.AddSingleton<T>();
        services.AddSingleton(sp => new OldPasswords(sp.GetRequiredService<T>()));
        services.AddSingleton<IAuthenticator>(sp => sp.GetRequiredService<T>());
        services.AddSingleton<IAccountStatus>(sp => sp.GetRequiredService<T>());
        services.AddSingleton<IDirectory>(sp => sp.GetRequiredService<T>());
    }
}
