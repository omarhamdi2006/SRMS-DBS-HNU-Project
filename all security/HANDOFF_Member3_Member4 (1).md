# SRMS – Handoff (Members 3 and 4)

Date: 2026-12-17

## Where we are
Database side is installed and tested. The **Instructor screen is fully verified** against the database. The Guest, Student and TA screens (Member 4) have not been run yet. Report section, GitHub upload and integration remain.

## What's done
| Area | File(s) | Status |
|---|---|---|
| Database | `01`, `02` | Run once on a clean `SecureSRMS` (after `00_Reset_Database.sql`) |
| Member 3 – MLS + Inference | `03_MLS_Inference.sql` (= `30_…`), tests `04_…` (= `31_…`) | Installed; tests run; all "expected block" messages and allowed cases correct; screenshots taken |
| Member 4 – Flow Control | `05_FlowControl.sql` (= `40_…`), tests `06_…` (= `41_…`) | Installed; tests run; all correct; screenshots taken |
| GUI demo project | `SRMS_GUI_Demo/` (.NET Framework 4.8 WinForms) | Builds and runs in Visual Studio 2022 (kept in its own folder, e.g. `C:\SRMS_GUI_Demo`) |
| Instructor screen (Member 3) | `InstructorForm.cs` | **Verified by screenshots:** grades decrypted, Save grade works, attendance "Mark present" adds rows, statistics released for 3 students (avg 85.75, min 79.25, max 89.50) |
| GUI copy protection | `FlowGuard.cs` + `Program.cs` hook | **Verified:** Ctrl+C on the Secret grades grid copies nothing (Notepad stayed empty) |
| Report helper | `Test_Cases_For_Report.md` | Test tables for MLS, Inference, Flow + GUI table (G01–G06) |
| Docs | `README_Member3_Member4.md` | Run order, fixes, design decisions |

## What's next (the user – Members 3 and 4)
1. **Finish the GUI run-through** from the Launcher:
   - **Guest (UserID 6):** course table loads; Export opens a save dialog (Unclassified data allowed).
   - **Student (UserID 4):** 4 tabs load; Export/Print/Save/Copy on Grades or Attendance shows "action blocked".
   - **TA (UserID 3):** Students tab loads; Export on Students works (Confidential); Export on Attendance is blocked; Mark present/absent works.
   - Also try: Publish selected / Unpublish selected on the Instructor Grades tab.
2. **Open question:** the user mentioned something "was not being sent/printed and then printed after trying again" (unclear). Print on Grades/Attendance must be **blocked**; Print is allowed only on Student/Course tables. Clarify which screen and table if a Secret grid printed.
3. **Fill the GUI table (G01–G06)** in `Test_Cases_For_Report.md` with Pass/Fail and screenshots: Ctrl+C (done, Pass), right-click has no Copy, blocked buttons message box, Export on Student/Course works, Print Screen clears clipboard, capture of a Secret window is blank.
4. **Screenshots** of each screen (Instructor, TA, Student, Guest) and of the blocked-action message box.
5. **Report section:** paste the tables from `Test_Cases_For_Report.md`, add the SQL screenshots under MLS / Inference / Flow Control, add the GUI screenshots.
6. **GitHub:** SQL files (03–06 or 30/31/40/41, one naming), the C# files, README, test-cases file; one folder per member.
7. **Demo prep:** explain No Read Up / No Write Down (why Admin is blocked from writing Secret grades), K≥3 inference control, down-flow blocking, GUI restrictions.

## What's next (other members)
- Member 1: login form opens the right screen after login (`new TAForm(connStr, userId).Show()`, `InstructorForm`, `StudentForm`, `GuestForm`). `LauncherForm.cs` and `Program.cs` are demo-only; the final app must also set `InstructorForm.ProtectSecretPanel = FlowGuard.Protect;` at start-up.
- Member 2: Admin screen and RBAC tests.
- Member 5: merge all `.cs` (namespace `SRMS`) into the final `.sln`, Part B (RoleRequests), `.bak` backup, final report, demo video.

## Decisions to confirm with the team
1. Admin (clearance 4) cannot write Secret grades/attendance via Member 3's procedures (No Write Down); Admin edits grades through Member 2's `usp_UpsertGrade`.
2. A student reads own published grades and own attendance (security matrix) as a controlled release.
3. GUI uses `System.Data.SqlClient` (built in on .NET Framework 4.8); change the `using` if the final solution uses `Microsoft.Data.SqlClient`.
4. Attendance can be recorded several times for the same student on the same day (no duplicate prevention). Add a once-per-day rule if the team wants it.

## Known issues / lessons learned
- **Keep the project in its own folder**; opening it from `Downloads` made VS compile unrelated `.cs` files. The `.csproj` now lists only its own files.
- **Never run 01 or 02 twice** on the same database. To start over: `00_Reset_Database.sql`, then 01–06 once each.
- "EXECUTE permission was denied" lines at the end of 02 are intentional RBAC test results.
- 02's test TC-RBAC-05 turns user 5 (Omar Khaled) into a TA; the Launcher uses user 4 for Student.
- After an action the status bar shows "Loaded." (the screen refreshes after saving); the saved data appears in the grid.
- Red marks in SSMS with 0 errors in Messages are IntelliSense cache (Ctrl+Shift+R).
- Print is a one-page text preview; `WDA_EXCLUDEFROMCAPTURE` needs Windows 10 2004+.

## Latest changes (2026-12-17, later)
- `InstructorForm.cs` now protects its Secret grids by default (no Ctrl+C/Ctrl+A, no right-click menu); verified. `FlowGuard.Protect` is an optional stronger layer (also blocks screen capture).
- `FlowGuard.BlockScreenCapture` (default true) + a "Allow screenshots (report only)" checkbox in the demo `LauncherForm`: Secret windows cannot be screenshotted (test G06). Take report screenshots of Secret screens with the phone, or tick the box (untick for the demo).
- Verified by the user so far: Instructor screen (all tabs), copy blocked, Guest screen. Student and TA screens: run the Export/Save/Print/Copy checks and take photos.
