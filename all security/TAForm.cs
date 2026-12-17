/* MEMBER 4 - TA SCREEN
   - Manage attendance (record + view) for assigned courses only
   - View Confidential student data ONLY for courses assigned to this TA (restricted view)
   - No access to grades (no grades tab, and SQL blocks it anyway)
   Open it after login:  new TAForm(connectionString, userId).Show();            */
using System;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Windows.Forms;

namespace SRMS
{
    public class TAForm : Form
    {
        private readonly string _cs;
        private readonly int _uid;
        private bool _loading;

        private readonly ComboBox cboCourse = new ComboBox();
        private readonly ComboBox cboStudent = new ComboBox();
        private readonly DataGridView gridStudents = new DataGridView();
        private readonly DataGridView gridAttendance = new DataGridView();
        private readonly DataGridView gridStats = new DataGridView();
        private readonly Label lblStatus = new Label();

        public TAForm(string connectionString, int userId)
        {
            _cs = connectionString;
            _uid = userId;

            Text = "SRMS - Teaching Assistant";
            Size = new Size(920, 620);
            StartPosition = FormStartPosition.CenterScreen;

            // top bar: course selection
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 40;
            Label lc = new Label();
            lc.Text = "Assigned course:";
            lc.AutoSize = true;
            lc.Location = new Point(10, 12);
            cboCourse.DropDownStyle = ComboBoxStyle.DropDownList;
            cboCourse.DisplayMember = "CourseName";
            cboCourse.ValueMember = "CourseID";
            cboCourse.Width = 300;
            cboCourse.Location = new Point(120, 8);
            cboCourse.SelectedIndexChanged += delegate { if (!_loading) RefreshAll(); };
            top.Controls.Add(lc);
            top.Controls.Add(cboCourse);

            lblStatus.Dock = DockStyle.Bottom;
            lblStatus.Height = 24;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;

            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;

            // tab 1: students (Confidential, restricted columns)
            TabPage tpStudents = new TabPage("Students (my courses)");
            tpStudents.Controls.Add(FlowGuard.Wrap(this, gridStudents, _cs, _uid, "Student"));

            // tab 2: attendance (Secret) + record controls
            TabPage tpAtt = new TabPage("Attendance");
            Panel rec = new Panel();
            rec.Dock = DockStyle.Bottom;
            rec.Height = 40;
            cboStudent.DropDownStyle = ComboBoxStyle.DropDownList;
            cboStudent.DisplayMember = "FullName";
            cboStudent.ValueMember = "StudentID";
            cboStudent.Width = 240;
            cboStudent.Location = new Point(10, 8);
            Button bPresent = new Button();
            bPresent.Text = "Mark present";
            bPresent.Location = new Point(260, 7);
            bPresent.Width = 110;
            bPresent.Click += delegate { Record(true); };
            Button bAbsent = new Button();
            bAbsent.Text = "Mark absent";
            bAbsent.Location = new Point(380, 7);
            bAbsent.Width = 110;
            bAbsent.Click += delegate { Record(false); };
            rec.Controls.Add(cboStudent);
            rec.Controls.Add(bPresent);
            rec.Controls.Add(bAbsent);
            Panel attPanel = FlowGuard.Wrap(this, gridAttendance, _cs, _uid, "Attendance");
            tpAtt.Controls.Add(attPanel);
            tpAtt.Controls.Add(rec);
            attPanel.BringToFront();

            // tab 3: inference-safe statistics (groups of >= 3 students)
            TabPage tpStats = new TabPage("Course statistics");
            tpStats.Controls.Add(FlowGuard.Wrap(this, gridStats, _cs, _uid, "Attendance"));

            tabs.TabPages.Add(tpStudents);
            tabs.TabPages.Add(tpAtt);
            tabs.TabPages.Add(tpStats);

            Controls.Add(tabs);
            Controls.Add(top);
            Controls.Add(lblStatus);
            tabs.BringToFront();

            Load += delegate { LoadCourses(); };
        }

        private int CourseId()
        {
            DataRowView r = cboCourse.SelectedItem as DataRowView;
            return r == null ? -1 : Convert.ToInt32(r["CourseID"]);
        }

        private void Info(string text, bool error)
        {
            lblStatus.ForeColor = error ? Color.Firebrick : Color.DarkGreen;
            lblStatus.Text = "  " + text;
        }

        private void LoadCourses()
        {
            try
            {
                _loading = true;
                cboCourse.DataSource = FlowGuard.Query(_cs, "dbo.usp_Course_GetAssigned", FlowGuard.P("@UserID", _uid));
                _loading = false;
                RefreshAll();
            }
            catch (SqlException ex) { _loading = false; Info(ex.Message, true); }
        }

        private void RefreshAll()
        {
            int course = CourseId();
            if (course < 0) { Info("No assigned courses.", true); return; }
            try
            {
                DataTable students = FlowGuard.Query(_cs, "dbo.usp_TA_GetStudents",
                                                     FlowGuard.P("@UserID", _uid), FlowGuard.P("@CourseID", course));
                gridStudents.DataSource = students;
                cboStudent.DataSource = students.Copy();
                gridAttendance.DataSource = FlowGuard.Query(_cs, "dbo.usp_Attendance_Get",
                                                            FlowGuard.P("@UserID", _uid), FlowGuard.P("@CourseID", course));
                gridStats.DataSource = FlowGuard.Query(_cs, "dbo.usp_Student_CourseStats", FlowGuard.P("@UserID", _uid));
                Info(gridStats.Rows.Count == 0
                     ? "Statistics hidden: groups with fewer than 3 students are suppressed (inference control)."
                     : "Loaded.", false);
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }

        private void Record(bool present)
        {
            DataRowView s = cboStudent.SelectedItem as DataRowView;
            if (s == null) { Info("Select a student first.", true); return; }
            try
            {
                FlowGuard.Query(_cs, "dbo.usp_Attendance_Record",
                                FlowGuard.P("@UserID", _uid),
                                FlowGuard.P("@StudentID", Convert.ToInt32(s["StudentID"])),
                                FlowGuard.P("@CourseID", CourseId()),
                                FlowGuard.P("@Status", present));
                Info("Attendance recorded.", false);
                RefreshAll();
            }
            catch (SqlException ex) { Info(ex.Message, true); }
        }
    }
}
