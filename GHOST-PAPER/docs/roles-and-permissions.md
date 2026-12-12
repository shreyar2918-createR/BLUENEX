# Roles and Permissions

| Role Claim (`role`) | Display Name | Allowed API Prefixes | Frontend Route |
| :--- | :--- | :--- | :--- |
| `super_admin` | Super Admin / Controller | `/api/v1/admin/*`, oversight across modules | `/controller` |
| `question_setter` | Question Setter | `/api/v1/papers/*`, `/api/v1/security/seal`, `/api/v1/ai-leak/fingerprints` | `/setter` |
| `trustee` | Trustee | `/api/v1/security/approve`, `/api/v1/security/quorum/*`, `/api/v1/security/release/*` | `/trustee` |
| `examination_centre` | Examination Centre | `/api/v1/offline/bundle`, `/api/v1/offline/verify` | `/centre` |
| `investigation_team` | Investigation Team | `/api/v1/ai-leak/scan`, `/api/v1/admin/audit-logs` | `/investigation` |
