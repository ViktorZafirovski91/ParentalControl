using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FamilySafety.Api.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AuditActorTypeOperator : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_audit_events_actor_type",
                schema: "audit",
                table: "audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_audit_events_actor_type",
                schema: "audit",
                table: "audit_events",
                sql: "\"ActorType\" IN ('parent', 'anonymous', 'system', 'operator')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_audit_events_actor_type",
                schema: "audit",
                table: "audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_audit_events_actor_type",
                schema: "audit",
                table: "audit_events",
                sql: "\"ActorType\" IN ('parent', 'anonymous', 'system')");
        }
    }
}
