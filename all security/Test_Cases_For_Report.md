# Test cases for the report – Members 3 and 4

Run `04_MLS_Inference_Tests.sql` and `06_FlowControl_Tests.sql`, then put your screenshot under each table.
"Result" = what SQL Server returned (taken from the test scripts' own messages). Mark **Pass** when your screenshot shows the same.

## 1. Multilevel Security (Bell–LaPadula)

| ID | Scenario | Expected | Result message / output | Status |
|---|---|---|---|---|
| M01 | `fn_CanRead` with clearance 2 / 3 / 4 on a Secret object | 0 / 1 / 1 (No Read Up) | 0, 1, 1 | Pass |
| M02 | `fn_CanWrite` with clearance 4 / 3 / 2 on a Secret object | 0 / 1 / 1 (No Write Down) | 0, 1, 1 | Pass |
| T01 | Instructor saves grade 88.50 (assigned course, enrolled student) | Success, stored AES-encrypted | Grade saved | Pass |
| T02 | Instructor reads grades | Success, decrypted values | Grades table shown | Pass |
| T03 | TA reads grades | Blocked | Only Admin/Instructor may read grades. | Pass |
| T04 | Student reads grades | Blocked | Only Admin/Instructor may read grades. | Pass |
| T05 | Grade = 150 | Blocked | Grade must be between 0 and 100. | Pass |
| T06 | Student not enrolled in the course | Blocked | Student is not enrolled in this course. | Pass |
| T06b | Instructor writes in a course he is not assigned to | Blocked | Instructor is not assigned to this course. | Pass |
| T07 | Student reads own published grades | Own published rows only | One row (own grade) | Pass |
| W01 | Admin (Top Secret) writes a Secret grade | Blocked – No Write Down | No Write Down: clearance is higher than the Secret classification of Grades. | Pass |
| W02 | Admin (Top Secret) records Secret attendance | Blocked – No Write Down | No Write Down: … classification of Attendance. | Pass |
| T08 | Student records own attendance | Blocked | Role is not allowed. | Pass |
| T09 | TA records attendance (assigned course) | Success | Attendance recorded | Pass |
| T10 | Student reads own attendance | Own rows only | Rows of the student only | Pass |
| T11 | TA reads attendance of assigned course | Success | Rows shown | Pass |
| T11b | TA reads attendance of unassigned course | Blocked | User is not assigned to this course. | Pass |
| T13b | Guest requests course list | Blocked | Role is not allowed. | Pass |

## 2. Inference Control (minimum group size = 3)

| ID | Scenario | Expected | Result message / output | Status |
|---|---|---|---|---|
| T12 | TA reads students of assigned course (restricted view) | Only StudentID, name, department, course | Restricted columns shown | Pass |
| T13 | TA reads roster of unassigned course | Blocked | TA is not assigned to this course. | Pass |
| T14 | Grade statistics, course with 3 distinct students | Released | Count, average, min, max shown | Pass |
| T15 | Grade statistics, course with fewer than 3 students | Blocked | Inference blocked: an aggregate needs at least 3 distinct students. | Pass |
| T16 | Student/TA attendance statistics | Only groups with ≥ 3 students, only own courses | Course 1 only | Pass |
| T17 | Audit trail | Denied attempts logged with WasAllowed = 0 | Rows in `AccessAudit` | Pass |

## 3. Flow Control

| ID | Scenario | Expected | Result message / output | Status |
|---|---|---|---|---|
| F01 | Student exports Secret Grades | Blocked | GUI action blocked for Secret/Top Secret data. | Pass |
| F02 | Instructor prints Secret Attendance | Blocked | GUI action blocked for Secret/Top Secret data. | Pass |
| F03 | Instructor copies Secret Grades | Blocked | GUI action blocked for Secret/Top Secret data. | Pass |
| F03b | Admin saves Top Secret Users | Blocked | GUI action blocked for Secret/Top Secret data. | Pass |
| F04 | TA exports Confidential Student directory | Allowed | GUI action allowed | Pass |
| F05 | Guest exports Unclassified Course info | Allowed | GUI action allowed | Pass |
| F05b | Guest exports Confidential Student data | Blocked | No Read Up: insufficient clearance for this object. | Pass |
| F05c | Unsupported action (EMAIL) | Blocked | Unsupported GUI action. | Pass |
| F06 | Grades (3) → Course (1) | Blocked (down-flow) | Flow Control blocked downward data movement. | Pass |
| F07 | Attendance (3) → Student (2) | Blocked (down-flow) | Flow Control blocked downward data movement. | Pass |
| F07b | Users (4) → Grades (3) | Blocked (down-flow) | Flow Control blocked downward data movement. | Pass |
| F08 | Course (1) → Grades (3) | Allowed (up-flow) | Flow allowed | Pass |
| F09 | Student (2) → Instructor (2) | Allowed (same level) | Flow allowed | Pass |
| F10 | Publish Secret data to public Course | Blocked | Flow Control blocked publishing classified data to Course. | Pass |
| F11 | Publish Unclassified note to Course | Allowed | Public course note published | Pass |
| F11b | Student publishes a note | Blocked | Only Admin/Instructor may publish course notes. | Pass |
| F12 | TA requests generic data movement | Blocked | Only Admin/Instructor may request data movement. | Pass |
| F12b | Invalid user | Blocked | Invalid UserID. | Pass |
| F13 | Admin reviews denied flows | List of FLOW_* denials | `vw_FlowViolations` rows | Pass |

## 4. GUI flow restrictions (bonus) – fill in after running the screens

| ID | Scenario | Expected | Status |
|---|---|---|---|
| G01 | Ctrl+C on the Grades / Attendance grid | Nothing is copied | ☐ |
| G02 | Right-click on a Secret grid | No Copy menu | ☐ |
| G03 | Export / Save / Print / Copy button on Grades or Attendance | Message box "action blocked" | ☐ |
| G04 | Export on Student or Course data | Save dialog opens, CSV written | ☐ |
| G05 | Print Screen while a Secret screen is open | Clipboard cleared | ☐ |
| G06 | Screen capture of a Secret window | Window blank/black | ☐ |
