export const USER_ROLES = {
  SUPER_ADMIN: "super_admin",
  QUESTION_SETTER: "question_setter",
  TRUSTEE: "trustee",
  EXAMINATION_CENTRE: "examination_centre",
  INVESTIGATION_TEAM: "investigation_team",
} as const;

export type UserRole = (typeof USER_ROLES)[keyof typeof USER_ROLES];

export const ROLE_LABELS: Record<UserRole, string> = {
  [USER_ROLES.SUPER_ADMIN]: "Super Admin / Controller",
  [USER_ROLES.QUESTION_SETTER]: "Question Setter",
  [USER_ROLES.TRUSTEE]: "Trustee",
  [USER_ROLES.EXAMINATION_CENTRE]: "Examination Centre",
  [USER_ROLES.INVESTIGATION_TEAM]: "Investigation Team",
};

export const ROLE_HOME_ROUTES: Record<UserRole, string> = {
  [USER_ROLES.SUPER_ADMIN]: "/controller",
  [USER_ROLES.QUESTION_SETTER]: "/setter",
  [USER_ROLES.TRUSTEE]: "/trustee",
  [USER_ROLES.EXAMINATION_CENTRE]: "/centre",
  [USER_ROLES.INVESTIGATION_TEAM]: "/investigation",
};

export function isValidUserRole(value: unknown): value is UserRole {
  return typeof value === "string" && Object.values(USER_ROLES).includes(value as UserRole);
}
