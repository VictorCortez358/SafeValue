using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using SafeValue.Authorization;
using SafeValue.Models;

namespace SafeValue.Data;

public static class DbSeeder
{
    public static async Task SeedDefaultUserAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();

        await dbContext.Database.MigrateAsync();

        await EnsureRolesAsync(roleManager);

        const string defaultEmail = "admin@safevalue.local";
        const string defaultPassword = "Admin123!";

        await EnsureIdentityUserWithRoleAsync(userManager, "admin", defaultEmail, defaultPassword, AppRoles.PlatformAdmin);
        await EnsureIdentityUserWithRoleAsync(userManager, "security", "security@safevalue.local", defaultPassword, AppRoles.SecurityAnalyst);
        await EnsureIdentityUserWithRoleAsync(userManager, "finance", "finance@safevalue.local", defaultPassword, AppRoles.FinanceManager);
        await EnsureIdentityUserWithRoleAsync(userManager, "auditor", "auditor@safevalue.local", defaultPassword, AppRoles.Auditor);
        await EnsureIdentityUserWithRoleAsync(userManager, "user", "user@safevalue.local", defaultPassword, AppRoles.StandardUser);

        var adminUser = await dbContext.AppUsers.FirstOrDefaultAsync(u => u.Username == "admin");
        if (adminUser is not null)
        {
            if (string.IsNullOrWhiteSpace(adminUser.PasswordHash) || !adminUser.PasswordHash.StartsWith("$2", StringComparison.Ordinal))
            {
                adminUser.PasswordHash = BCrypt.Net.BCrypt.HashPassword("Admin123!");
                await dbContext.SaveChangesAsync();
            }

            return;
        }

        var user = new User
        {
            Username = "admin",
            Email = "admin@safevalue.local",
            PasswordHash = BCrypt.Net.BCrypt.HashPassword("Admin123!")
        };

        dbContext.AppUsers.Add(user);
        await dbContext.SaveChangesAsync();
    }

    private static async Task EnsureRolesAsync(RoleManager<IdentityRole> roleManager)
    {
        var roles = new[]
        {
            AppRoles.PlatformAdmin,
            AppRoles.SecurityAnalyst,
            AppRoles.FinanceManager,
            AppRoles.Auditor,
            AppRoles.StandardUser
        };

        foreach (var role in roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                var roleResult = await roleManager.CreateAsync(new IdentityRole(role));
                if (!roleResult.Succeeded)
                {
                    throw new InvalidOperationException($"No se pudo crear el rol '{role}'.");
                }
            }
        }
    }

    private static async Task EnsureIdentityUserWithRoleAsync(
        UserManager<IdentityUser> userManager,
        string userName,
        string email,
        string password,
        string role)
    {
        var identityUser = await userManager.FindByEmailAsync(email);
        if (identityUser is null)
        {
            identityUser = new IdentityUser
            {
                UserName = userName,
                Email = email,
                EmailConfirmed = true
            };

            var createResult = await userManager.CreateAsync(identityUser, password);
            if (!createResult.Succeeded)
            {
                throw new InvalidOperationException($"No se pudo crear el usuario '{email}'.");
            }
        }

        if (!await userManager.IsInRoleAsync(identityUser, role))
        {
            var roleAssignResult = await userManager.AddToRoleAsync(identityUser, role);
            if (!roleAssignResult.Succeeded)
            {
                throw new InvalidOperationException($"No se pudo asignar el rol '{role}' al usuario '{email}'.");
            }
        }
    }
}
