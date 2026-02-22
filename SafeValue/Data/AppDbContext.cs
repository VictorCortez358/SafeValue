using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using SafeValue.Models;

namespace SafeValue.Data;

public class AppDbContext(DbContextOptions<AppDbContext> options) : IdentityDbContext(options)
{
    public DbSet<User> AppUsers => Set<User>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<User>(entity =>
        {
            entity.ToTable("Users");
            entity.HasKey(x => x.UserID);
            entity.Property(x => x.UserID).ValueGeneratedOnAdd();
            entity.Property(x => x.Username).HasMaxLength(100).HasColumnType("VARCHAR(100)");
            entity.Property(x => x.Email).HasMaxLength(100).HasColumnType("VARCHAR(100)");
            entity.Property(x => x.PasswordHash).HasMaxLength(500).HasColumnType("VARCHAR(500)");
        });
    }
}
