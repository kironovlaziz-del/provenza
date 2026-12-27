// Team administrators (backend services/team_admins.py): people a module lets
// act as an administrator within a team. The server decides each request; this
// only decides what the console offers.
import type { User } from "./types";

type Who = Pick<User, "role" | "admin_teams"> | null | undefined;

export const TEAM_ADMIN = "team_admin";

/** Administers at least one team. */
export const isTeamAdmin = (user: Who): boolean => (user?.admin_teams?.length ?? 0) > 0;

/** Manages what belongs to this team: an administrator, or the team's own. */
export const manages = (user: Who, teamId: number | null | undefined): boolean =>
  user?.role === "admin" || (teamId != null && !!user?.admin_teams?.includes(teamId));

/** The role the navigation goes by: a plain user who administers a team sees a little more. */
export const navRole = (user: Who): string | undefined =>
  (user?.role === "user" && isTeamAdmin(user) ? TEAM_ADMIN : user?.role);
