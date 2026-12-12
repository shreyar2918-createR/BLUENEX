from enum import StrEnum


class UserRole(StrEnum):
    """Canonical RBAC roles across Firebase claims, FastAPI, and React."""

    SUPER_ADMIN = "super_admin"
    QUESTION_SETTER = "question_setter"
    TRUSTEE = "trustee"
    EXAMINATION_CENTRE = "examination_centre"
    INVESTIGATION_TEAM = "investigation_team"
