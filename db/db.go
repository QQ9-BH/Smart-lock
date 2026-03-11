package db

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const schema = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    group_code TEXT NOT NULL DEFAULT '',
    join_key TEXT NOT NULL UNIQUE,
    description TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    first_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    serial TEXT DEFAULT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    role TEXT NOT NULL CHECK(role IN ('admin','user')) DEFAULT 'user',
    group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TRIGGER IF NOT EXISTS trg_users_updated_at
AFTER UPDATE ON users
FOR EACH ROW
BEGIN
    UPDATE users SET updated_at = CURRENT_TIMESTAMP WHERE id = OLD.id;
END;

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_group ON users(group_id);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL UNIQUE,
    device_token TEXT NOT NULL,
    group_id INTEGER NOT NULL,
    lock_name TEXT,
    battery_pct INTEGER,
    online INTEGER NOT NULL DEFAULT 0,
    last_seen TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (group_id) REFERENCES groups(id)
);
`

const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	StatusActive   = "active"
	StatusPending  = "pending"
	StatusDisabled = "disabled"
)

type Group struct {
	ID          int64
	Name        string
	GroupCode   string
	JoinKey     string
	Description sql.NullString
	CreatedAt   string
}

// GetUserByID returns a user by id.
func GetUserByID(conn *sql.DB, userID int64) (*User, error) {
	row := conn.QueryRow(`SELECT id, username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id, is_active, created_at, updated_at FROM users WHERE id = ?`, userID)
	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone, &u.Serial, &u.Status, &u.Role, &u.GroupID, &u.IsActive, &u.CreatedAt, &u.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select user by id: %w", err)
	}
	return &u, nil
}

// ListUsersByStatuses lists users for a group filtered by status list.
func ListUsersByStatuses(conn *sql.DB, groupID int64, statuses []string) ([]User, error) {
	if len(statuses) == 0 {
		return []User{}, nil
	}
	qMarks := strings.Repeat("?,", len(statuses))
	qMarks = strings.TrimSuffix(qMarks, ",")
	args := make([]any, 0, len(statuses)+1)
	args = append(args, groupID)
	for _, st := range statuses {
		args = append(args, st)
	}
	rows, err := conn.Query(fmt.Sprintf(`SELECT id, username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id, is_active, created_at, updated_at
        FROM users WHERE group_id = ? AND status IN (%s) ORDER BY created_at DESC`, qMarks), args...)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone, &u.Serial, &u.Status, &u.Role, &u.GroupID, &u.IsActive, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		out = append(out, u)
	}
	return out, nil
}

// ListUsersByGroup returns all users for a group.
func ListUsersByGroup(conn *sql.DB, groupID int64) ([]User, error) {
	rows, err := conn.Query(`SELECT id, username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id, is_active, created_at, updated_at
        FROM users WHERE group_id = ? ORDER BY created_at DESC`, groupID)
	if err != nil {
		return nil, fmt.Errorf("list users by group: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone, &u.Serial, &u.Status, &u.Role, &u.GroupID, &u.IsActive, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		out = append(out, u)
	}
	return out, nil
}

// ListAllUsers returns every user across groups.
func ListAllUsers(conn *sql.DB) ([]User, error) {
	rows, err := conn.Query(`SELECT id, username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id, is_active, created_at, updated_at
        FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list all users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone, &u.Serial, &u.Status, &u.Role, &u.GroupID, &u.IsActive, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		out = append(out, u)
	}
	return out, nil
}

// UpdateUserStatus updates status with group guard.
func UpdateUserStatus(conn *sql.DB, userID, groupID int64, status string) error {
	if status != StatusActive && status != StatusPending && status != StatusDisabled {
		return fmt.Errorf("invalid status: %s", status)
	}
	// Derive is_active flag from logical status.
	// Only "active" means is_active = 1; pending/disabled mean is_active = 0.
	activeFlag := 0
	if status == StatusActive {
		activeFlag = 1
	}
	res, err := conn.Exec(`UPDATE users SET status = ?, is_active = ? WHERE id = ? AND group_id = ?`, status, activeFlag, userID, groupID)
	if err != nil {
		return fmt.Errorf("update status: %w", err)
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetUserStatus updates a user's status by id without checking group_id.
// This is a simple helper used by admin flows that have already enforced group membership.
func SetUserStatus(conn *sql.DB, userID int64, status string) error {
	if status != StatusActive && status != StatusPending && status != StatusDisabled {
		return fmt.Errorf("invalid status: %s", status)
	}
	if userID <= 0 {
		return fmt.Errorf("invalid user id")
	}
	activeFlag := 0
	if status == StatusActive {
		activeFlag = 1
	}
	if _, err := conn.Exec(`UPDATE users SET status = ?, is_active = ? WHERE id = ?`, status, activeFlag, userID); err != nil {
		return fmt.Errorf("set status: %w", err)
	}
	return nil
}

// UpdateUserRole updates a user's role within a group scope.
func UpdateUserRole(conn *sql.DB, userID, groupID int64, role string) error {
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("invalid role: %s", role)
	}
	res, err := conn.Exec(`UPDATE users SET role = ? WHERE id = ? AND group_id = ?`, role, userID, groupID)
	if err != nil {
		return fmt.Errorf("update role: %w", err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteUserInGroup removes user ensuring group match.
func DeleteUserInGroup(conn *sql.DB, userID, groupID int64) error {
	res, err := conn.Exec(`DELETE FROM users WHERE id = ? AND group_id = ?`, userID, groupID)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetDeviceByGroup returns first device for a group.
func GetDeviceByGroup(conn *sql.DB, groupID int64) (*Device, error) {
	row := conn.QueryRow(`SELECT id, device_id, device_token, group_id, last_seen, lock_name, battery_pct, online, created_at FROM devices WHERE group_id = ? LIMIT 1`, groupID)
	var d Device
	if err := row.Scan(&d.ID, &d.DeviceID, &d.DeviceToken, &d.GroupID, &d.LastSeen, &d.LockName, &d.BatteryPct, &d.Online, &d.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select device: %w", err)
	}
	return &d, nil
}

type User struct {
	ID           int64
	Username     string
	Email        string
	PasswordHash string
	FirstName    string
	LastName     string
	Phone        string
	Serial       sql.NullString
	Status       string
	Role         string
	GroupID      sql.NullInt64
	IsActive     bool
	CreatedAt    string
	UpdatedAt    string
}

type Device struct {
	ID          int64
	DeviceID    string
	DeviceToken string
	GroupID     int64
	LastSeen    sql.NullString
	LockName    sql.NullString
	BatteryPct  sql.NullInt64
	Online      bool
	CreatedAt   string
}

// UpsertDevice updates last_seen/online/battery/lock_name for a device identified by device_id; creates if missing.
func UpsertDevice(conn *sql.DB, deviceID, deviceToken string, groupID int64, lockName string, batteryPct sql.NullInt64, online bool, lastSeen string) error {
	deviceID = strings.TrimSpace(deviceID)
	deviceToken = strings.TrimSpace(deviceToken)
	if deviceID == "" || deviceToken == "" {
		return errors.New("device_id and device_token are required")
	}

	_, err := conn.Exec(`INSERT INTO devices(device_id, device_token, group_id, lock_name, battery_pct, online, last_seen)
		VALUES(?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET device_token=excluded.device_token, group_id=excluded.group_id, lock_name=excluded.lock_name,
		battery_pct=excluded.battery_pct, online=excluded.online, last_seen=excluded.last_seen`,
		deviceID, deviceToken, groupID, nullableEmpty(lockName), nullableNullInt64(batteryPct), online, nullableEmpty(lastSeen))
	if err != nil {
		return fmt.Errorf("upsert device: %w", err)
	}
	return nil
}

// GetDeviceByCredentials authenticates a device by id + token.
func GetDeviceByCredentials(conn *sql.DB, deviceID, deviceToken string) (*Device, error) {
	row := conn.QueryRow(`SELECT id, device_id, device_token, group_id, last_seen, lock_name, battery_pct, online, created_at
        FROM devices WHERE device_id = ? AND device_token = ? LIMIT 1`, strings.TrimSpace(deviceID), strings.TrimSpace(deviceToken))
	var d Device
	if err := row.Scan(&d.ID, &d.DeviceID, &d.DeviceToken, &d.GroupID, &d.LastSeen, &d.LockName, &d.BatteryPct, &d.Online, &d.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select device auth: %w", err)
	}
	return &d, nil
}

// GetGroupByID returns a group by id.
func GetGroupByID(conn *sql.DB, id int64) (*Group, error) {
	row := conn.QueryRow(`SELECT id, name, group_code, join_key, description, created_at FROM groups WHERE id = ?`, id)
	var g Group
	if err := row.Scan(&g.ID, &g.Name, &g.GroupCode, &g.JoinKey, &g.Description, &g.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select group: %w", err)
	}
	return &g, nil
}

// Init opens (or creates) a SQLite database at dbPath and ensures the schema exists.
func Init(dbPath string) (*sql.DB, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("db path is required")
	}

	normalized := filepath.Clean(dbPath)
	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(ON)", normalized)

	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	if _, err := conn.Exec(schema); err != nil {
		conn.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	if err := applyMigrations(conn); err != nil {
		conn.Close()
		return nil, err
	}

	return conn, nil
}

// UserExists reports whether a user already exists by username or email.
func UserExists(conn *sql.DB, identifier string) (bool, error) {
	row := conn.QueryRow(`SELECT 1 FROM users WHERE username = ? OR email = ? LIMIT 1`, identifier, strings.ToLower(identifier))
	var one int
	err := row.Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("user exists: %w", err)
	}
	return true, nil
}

// EnsureUser creates a user if one does not already exist (by username or email).
func EnsureUser(conn *sql.DB, username, email, password, role string, groupID sql.NullInt64, firstName, lastName, phone, status, serial string) error {
	exists, err := UserExists(conn, username)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	exists, err = UserExists(conn, email)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err = CreateUser(conn, username, email, password, role, groupID, firstName, lastName, phone, status, serial)
	return err
}

// SetUserGroup updates the group_id for a user.
func SetUserGroup(conn *sql.DB, userID int64, groupID sql.NullInt64) error {
	_, err := conn.Exec(`UPDATE users SET group_id = ? WHERE id = ?`, nullableGroupID(groupID), userID)
	if err != nil {
		return fmt.Errorf("update user group: %w", err)
	}
	return nil
}

// CreateGroup inserts a new group and returns its id.
// joinPassword is hashed into join_key to avoid storing plain secrets.
// groupCode stores the human-readable code shared with devices/users.
func CreateGroup(conn *sql.DB, name, description, joinPassword string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("group name is required")
	}
	joinPassword = strings.TrimSpace(joinPassword)
	if joinPassword == "" {
		return 0, errors.New("group password is required")
	}
	groupCode := joinPassword
	joinKey, err := joinKeyFromPassword(joinPassword)
	if err != nil {
		return 0, err
	}

	res, err := conn.Exec(`INSERT INTO groups(name, group_code, join_key, description) VALUES(?, ?, ?, ?)`, name, groupCode, joinKey, description)
	if err != nil {
		return 0, fmt.Errorf("insert group: %w", err)
	}
	return res.LastInsertId()
}

// GetGroupByName fetches a group by name.
func GetGroupByName(conn *sql.DB, name string) (*Group, error) {
	row := conn.QueryRow(`SELECT id, name, group_code, join_key, description, created_at FROM groups WHERE name = ?`, strings.TrimSpace(name))
	var g Group
	if err := row.Scan(&g.ID, &g.Name, &g.GroupCode, &g.JoinKey, &g.Description, &g.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select group: %w", err)
	}
	return &g, nil
}

// GetGroupByPassword fetches a group using the provided join password.
func GetGroupByPassword(conn *sql.DB, joinPassword string) (*Group, error) {
	joinPassword = strings.TrimSpace(joinPassword)
	if joinPassword == "" {
		return nil, errors.New("group password is required")
	}
	joinKey, err := joinKeyFromPassword(joinPassword)
	if err != nil {
		return nil, err
	}

	row := conn.QueryRow(`SELECT id, name, group_code, join_key, description, created_at FROM groups WHERE join_key = ?`, joinKey)
	var g Group
	if err := row.Scan(&g.ID, &g.Name, &g.GroupCode, &g.JoinKey, &g.Description, &g.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select group: %w", err)
	}
	return &g, nil
}

// ListGroups returns all groups ordered by creation date (newest first).
func ListGroups(conn *sql.DB) ([]Group, error) {
	rows, err := conn.Query(`SELECT id, name, group_code, join_key, description, created_at FROM groups ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	defer rows.Close()

	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name, &g.GroupCode, &g.JoinKey, &g.Description, &g.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan group: %w", err)
		}
		out = append(out, g)
	}
	return out, nil
}

// CreateUser inserts a user with hashed password.
func CreateUser(conn *sql.DB, username, email, password, role string, groupID sql.NullInt64, firstName, lastName, phone, status, serial string) (int64, error) {
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(strings.ToLower(email))
	firstName = strings.TrimSpace(firstName)
	lastName = strings.TrimSpace(lastName)
	phone = strings.TrimSpace(phone)
	serial = strings.TrimSpace(serial)
	status = strings.TrimSpace(status)

	if username == "" || email == "" || password == "" {
		return 0, errors.New("username, email and password are required")
	}
	if firstName == "" || lastName == "" || phone == "" {
		return 0, errors.New("first name, last name and phone are required")
	}
	if status == "" {
		status = StatusPending
	}

	if role == "" {
		role = RoleUser
	}
	if role != RoleAdmin && role != RoleUser {
		return 0, fmt.Errorf("invalid role: %s", role)
	}
	if status != StatusActive && status != StatusPending && status != StatusDisabled {
		return 0, fmt.Errorf("invalid status: %s", status)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return 0, fmt.Errorf("hash password: %w", err)
	}

	res, err := conn.Exec(`INSERT INTO users(username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		username, email, string(hash), firstName, lastName, phone, nullableEmpty(serial), status, role, nullableGroupID(groupID))
	if err != nil {
		return 0, fmt.Errorf("insert user: %w", err)
	}
	return res.LastInsertId()
}

// AuthenticateUser returns the user if the password matches; nil if not found or mismatch.
func AuthenticateUser(conn *sql.DB, identifier, password string) (*User, error) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || password == "" {
		return nil, errors.New("identifier and password are required")
	}

	row := conn.QueryRow(`SELECT id, username, email, password_hash, first_name, last_name, phone, serial, status, role, group_id, is_active, created_at, updated_at
        FROM users
        WHERE (username = ? OR email = ?) AND is_active = 1
        LIMIT 1`, identifier, identifier)

	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.Email, &u.PasswordHash, &u.FirstName, &u.LastName, &u.Phone, &u.Serial, &u.Status, &u.Role, &u.GroupID, &u.IsActive, &u.CreatedAt, &u.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("select user: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, nil
	}

	return &u, nil
}

func nullableGroupID(id sql.NullInt64) any {
	if id.Valid {
		return id.Int64
	}
	return nil
}

func nullableEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func nullableNullInt64(v sql.NullInt64) any {
	if v.Valid {
		return v.Int64
	}
	return nil
}

// joinKeyFromPassword hashes the provided join password into a fixed-length key.
func joinKeyFromPassword(joinPassword string) (string, error) {
	joinPassword = strings.TrimSpace(joinPassword)
	if joinPassword == "" {
		return "", errors.New("group password is required")
	}
	sum := sha256.Sum256([]byte(joinPassword))
	return fmt.Sprintf("%x", sum), nil
}

// applyMigrations adds new columns when upgrading existing databases.
func applyMigrations(conn *sql.DB) error {
	migrations := []struct {
		table  string
		column string
		def    string
	}{
		{"users", "first_name", "TEXT NOT NULL DEFAULT ''"},
		{"users", "last_name", "TEXT NOT NULL DEFAULT ''"},
		{"users", "phone", "TEXT NOT NULL DEFAULT ''"},
		{"groups", "join_key", "TEXT"},
		{"groups", "group_code", "TEXT NOT NULL DEFAULT ''"},
		{"users", "serial", "TEXT"},
		{"users", "status", "TEXT NOT NULL DEFAULT 'active'"},
		{"devices", "device_id", "TEXT"},
	}

	for _, m := range migrations {
		exists, err := columnExists(conn, m.table, m.column)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := conn.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", m.table, m.column, m.def)); err != nil {
			return fmt.Errorf("add column %s.%s: %w", m.table, m.column, err)
		}
	}

	// Ensure unique index for join_key.
	if exists, err := columnExists(conn, "groups", "join_key"); err == nil && exists {
		if _, err := conn.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_join_key ON groups(join_key)`); err != nil {
			return fmt.Errorf("create index join_key: %w", err)
		}
	}

	// Partial unique indexes to keep duplicates only when values provided.
	if exists, err := columnExists(conn, "users", "phone"); err == nil && exists {
		_, _ = conn.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_phone ON users(group_id, phone) WHERE phone IS NOT NULL AND phone <> ''`)
	}
	if exists, err := columnExists(conn, "users", "serial"); err == nil && exists {
		_, _ = conn.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_group_serial ON users(group_id, serial) WHERE serial IS NOT NULL AND serial <> ''`)
	}

	return nil
}

func columnExists(conn *sql.DB, table, column string) (bool, error) {
	rows, err := conn.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, fmt.Errorf("pragma table_info %s: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, fmt.Errorf("scan table_info: %w", err)
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, nil
}
