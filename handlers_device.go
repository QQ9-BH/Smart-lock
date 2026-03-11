package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"os"
	"strconv"
	"sync"
	"time"

	"Meow/db"
)
 const otpTTL = 120 * time.Second
 var otpOnce sync.Once
 func ensureOTPTable() error {
    var err error
    otpOnce.Do(func() {
        _, err = database.Exec(`
 CREATE TABLE IF NOT EXISTS device_otps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
 );
 CREATE INDEX IF NOT EXISTS idx_device_otps_lookup ON device_otps(device_id, user_id, used, expires_at);
 `)
    })
    return err
}
func nowUTC() time.Time {
    return time.Now().UTC()
}
func otpHash(deviceID string, userID int64, otp string) string {
    sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", deviceID, userID, otp)))
    return hex.EncodeToString(sum[:])
 }
 func storeOTP(deviceID string, userID int64, otp string, expiresAt time.Time) error {
    if err := ensureOTPTable(); err != nil {
        return fmt.Errorf("ensure otp table: %w", err)
    }
    _, _ = database.Exec(
        `UPDATE device_otps SET used = 1 WHERE device_id = ? AND user_id = ? AND used = 0`,
        deviceID, userID,
    )
    h := otpHash(deviceID, userID, otp)
    _, err := database.Exec(
        `INSERT INTO device_otps (device_id, user_id, otp_hash, expires_at, used, created_at)
         VALUES (?, ?, ?, ?, 0, ?)`,
        deviceID,
        userID,
        h,
        expiresAt.Format(time.RFC3339),
        nowUTC().Format(time.RFC3339),
    )
    return err
}
func verifyOTP(deviceID string, userID int64, otp string) (bool, string, error) {
    if err := ensureOTPTable(); err != nil {
        return false, "server_otp_table_error", err
    }
    var (
        id       int64
        hashDB   string
        expiresS string
        usedInt  int
    )
    err := database.QueryRow(
        `SELECT id, otp_hash, expires_at, used
         FROM device_otps
         WHERE device_id = ? AND user_id = ?
         ORDER BY id DESC
         LIMIT 1`,
        deviceID, userID,
    ).Scan(&id, &hashDB, &expiresS, &usedInt)
    if err != nil {
        if errors.Is(err, sql.ErrNoRows) {
            return false, "no_otp", nil
        }
        return false, "db_error", err
    }
    if usedInt != 0 {
        return false, "otp_used", nil
    }
    expiresAt, err := time.Parse(time.RFC3339, expiresS)
    if err != nil {
        return false, "bad_expiry", err
    }
    if nowUTC().After(expiresAt) {
        _, _ = database.Exec(`UPDATE device_otps SET used = 1 WHERE id = ?`, id)
        return false, "otp_expired", nil
    }
    if otpHash(deviceID, userID, otp) != hashDB {
        return false, "otp_invalid", nil
    }
    _, err = database.Exec(`UPDATE device_otps SET used = 1 WHERE id = ?`, id)
    if err != nil {
        return false, "mark_used_failed", err
    }
    return true, "", nil
}
func sendEmail(to, subject, body string) error {
    host := os.Getenv("SMTP_HOST")
    port := os.Getenv("SMTP_PORT")
    user := os.Getenv("SMTP_USER")
    pass := os.Getenv("SMTP_PASS")
    if host == "" {
        host = "smtp.gmail.com"
    }
    if port == "" {
        port = "587"
    }
    if user == "" || pass == "" {
        return fmt.Errorf("missing SMTP_USER/SMTP_PASS")
    }
    msg := "From: " + user + "\r\n" +
        "To: " + to + "\r\n" +
        "Subject: " + subject + "\r\n" +
        "MIME-Version: 1.0\r\n" +
        "Content-Type: text/plain; charset=\"utf-8\"\r\n" +
        "\r\n" + body + "\r\n"
    auth := smtp.PlainAuth("", user, pass, host)
    return smtp.SendMail(host+":"+port, auth, user, []string{to}, []byte(msg))
}
func writeJSON(w http.ResponseWriter, status int, payload any) {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(status)
    _ = json.NewEncoder(w).Encode(payload)
 }
 // POST form: device_id, device_token, user_id
func HandlerDeviceCheckUser(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }
    if err := r.ParseForm(); err != nil {
        http.Error(w, "parse form", http.StatusBadRequest)
        return
    }
    deviceID := r.FormValue("device_id")
    deviceToken := r.FormValue("device_token")
    userIDStr := r.FormValue("user_id")
    if deviceID == "" || deviceToken == "" || userIDStr == "" {
        http.Error(w, "device_id, device_token and user_id are required", http.StatusBadRequest)
        return
    }
    userID, err := strconv.ParseInt(userIDStr, 10, 64)
    if err != nil || userID <= 0 {
        http.Error(w, "invalid user_id", http.StatusBadRequest)
        return
    }
    dev, err := db.GetDeviceByCredentials(database, deviceID, deviceToken)
    if err != nil {
        http.Error(w, fmt.Sprintf("device lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if dev == nil {
        writeJSON(w, 200, map[string]any{
            "allowed": false,
            "reason":  "invalid_device",
        })
        return
    }
    u, err := db.GetUserByID(database, userID)
    if err != nil {
        http.Error(w, fmt.Sprintf("user lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if u == nil {
        writeJSON(w, 200, map[string]any{
            "allowed": false,
            "reason":  "user_not_found",
        })
        return
    }
    if !u.GroupID.Valid || u.GroupID.Int64 != dev.GroupID {
        writeJSON(w, 200, map[string]any{
            "allowed": false,
            "reason":  "group_mismatch",
            "name":    u.FirstName,
            "phone":   u.Phone,
        })
        return
    }
    // Temporary debug logging for status consistency.
    log.Printf("DeviceCheck user_id=%d status=%s is_active=%v", u.ID, u.Status, u.IsActive)
    if u.Status != db.StatusActive {
        writeJSON(w, 200, map[string]any{
            "allowed": false,
            "reason":  "not_active",
            "name":    u.FirstName,
            "phone":   u.Phone,
        })
        return
    }
    if !u.IsActive {
        writeJSON(w, 200, map[string]any{
            "allowed": false,
            "reason":  "disabled",
            "name":    u.FirstName,
            "phone":   u.Phone,
        })
        return
    }
    _ = db.UpsertDevice(database, dev.DeviceID, dev.DeviceToken, dev.GroupID, dev.LockName.String, dev.BatteryPct, true, nowUTC().Format(time.RFC3339))
    writeJSON(w, 200, map[string]any{
        "allowed": true,
        "name":    u.FirstName,
        "email":   u.Email,
        "phone":   u.Phone,
    })
}

// POST form: device_id, device_token, user_id, otp
// Device generates OTP locally; server stores it and sends it by email.
func HandlerDeviceSendOTP(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }
    if err := r.ParseForm(); err != nil {
        http.Error(w, "parse form", http.StatusBadRequest)
        return
    }
    deviceID := r.FormValue("device_id")
    deviceToken := r.FormValue("device_token")
    userIDStr := r.FormValue("user_id")
    otp := r.FormValue("otp")
    if deviceID == "" || deviceToken == "" || userIDStr == "" || otp == "" {
        http.Error(w, "device_id, device_token, user_id, otp are required", http.StatusBadRequest)
        return
    }
    userID, err := strconv.ParseInt(userIDStr, 10, 64)
    if err != nil || userID <= 0 {
        http.Error(w, "invalid user_id", http.StatusBadRequest)
        return
    }
    dev, err := db.GetDeviceByCredentials(database, deviceID, deviceToken)
    if err != nil {
        http.Error(w, fmt.Sprintf("device lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if dev == nil {
        writeJSON(w, 200, map[string]any{"ok": false, "reason": "invalid_device"})
        return
    }
    u, err := db.GetUserByID(database, userID)
    if err != nil {
        http.Error(w, fmt.Sprintf("user lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if u == nil {
        writeJSON(w, 200, map[string]any{"ok": false, "reason": "user_not_found"})
        return
    }
    if !u.GroupID.Valid || u.GroupID.Int64 != dev.GroupID {
        writeJSON(w, 200, map[string]any{"ok": false, "reason": "group_mismatch"})
        return
    }
    if u.Status != db.StatusActive || !u.IsActive {
        writeJSON(w, 200, map[string]any{"ok": false, "reason": "not_active"})
        return
    }
    expiresAt := nowUTC().Add(otpTTL)
    if err := storeOTP(dev.DeviceID, u.ID, otp, expiresAt); err != nil {
        http.Error(w, fmt.Sprintf("store otp: %v", err), http.StatusInternalServerError)
        return
    }
    subject := "Your Door Access OTP"
    body := fmt.Sprintf(
        "Hello %s,\n\nYour OTP code is: %s\n\nThis code expires in %d seconds.\n",
        u.FirstName, otp, int(otpTTL.Seconds()),
    )
    go func(to string) {
        _ = sendEmail(to, subject, body)
    }(u.Email)
    writeJSON(w, 200, map[string]any{
        "ok":           true,
        "expires_in_s": int(otpTTL.Seconds()),
    })
}

// POST form: device_id, device_token, user_id, otp
 func HandlerDeviceVerifyOTP(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }
    if err := r.ParseForm(); err != nil {
        http.Error(w, "parse form", http.StatusBadRequest)
        return
    }
    deviceID := r.FormValue("device_id")
    deviceToken := r.FormValue("device_token")
    userIDStr := r.FormValue("user_id")
    otp := r.FormValue("otp")
    if deviceID == "" || deviceToken == "" || userIDStr == "" || otp == "" {
        http.Error(w, "device_id, device_token, user_id, otp are required", http.StatusBadRequest)
        return
    }
    userID, err := strconv.ParseInt(userIDStr, 10, 64)
    if err != nil || userID <= 0 {
        http.Error(w, "invalid user_id", http.StatusBadRequest)
        return
    }
    dev, err := db.GetDeviceByCredentials(database, deviceID, deviceToken)
    if err != nil {
        http.Error(w, fmt.Sprintf("device lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if dev == nil {
        writeJSON(w, 200, map[string]any{
            "unlock": false,
            "reason": "invalid_device",
        })
        return
    }
    u, err := db.GetUserByID(database, userID)
    if err != nil {
        http.Error(w, fmt.Sprintf("user lookup: %v", err), http.StatusInternalServerError)
        return
    }
    if u == nil {
        writeJSON(w, 200, map[string]any{
            "unlock": false,
            "reason": "user_not_found",
        })
        return
    }
    if !u.GroupID.Valid || u.GroupID.Int64 != dev.GroupID {
        writeJSON(w, 200, map[string]any{
            "unlock": false,
            "reason": "group_mismatch",
        })
        return
    }
    if u.Status != db.StatusActive || !u.IsActive {
        writeJSON(w, 200, map[string]any{
            "unlock": false,
            "reason": "not_active",
        })
        return
    }
    ok, reason, err := verifyOTP(dev.DeviceID, u.ID, otp)
    if err != nil {
        http.Error(w, fmt.Sprintf("verify otp: %v", err), http.StatusInternalServerError)
        return
    }
    if !ok {
        writeJSON(w, 200, map[string]any{
            "unlock": false,
            "reason": reason,
        })
        return
    }
    _ = db.UpsertDevice(database, dev.DeviceID, dev.DeviceToken, dev.GroupID, dev.LockName.String, dev.BatteryPct, true, nowUTC().Format(time.RFC3339))
    writeJSON(w, 200, map[string]any{
        "unlock": true,
        "reason": "",
    })
 }
 func HandlerAdminDeviceUpsert(w http.ResponseWriter, r *http.Request) {
    sess := requireAuth(w, r)
    if sess == nil {
        return
    }
    if sess.Role != db.RoleAdmin {
        http.Error(w, "Admins only", http.StatusForbidden)
        return
    }
    if !sess.GroupID.Valid || sess.GroupID.Int64 <= 0 {
        http.Error(w, "Admin is not assigned to a group. Create or join a group first.", http.StatusBadRequest)
        return
    }
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }
    if err := r.ParseForm(); err != nil {
        http.Error(w, "parse form", http.StatusBadRequest)
        return
    }
    deviceID := r.FormValue("device_id")
    deviceToken := r.FormValue("device_token")
    lockName := r.FormValue("lock_name")
    batteryStr := r.FormValue("battery_pct")
    onlineStr := r.FormValue("online")
    if deviceID == "" || deviceToken == "" {
        http.Error(w, "device_id and device_token are required", http.StatusBadRequest)
        return
    }
    groupID := sess.GroupID.Int64
    var batt sql.NullInt64
    if batteryStr != "" {
        if v, err := strconv.ParseInt(batteryStr, 10, 64); err == nil {
            batt = sql.NullInt64{Int64: v, Valid: true}
        }
    }
    online := true
    if onlineStr != "" {
        online = onlineStr == "true" || onlineStr == "1" || onlineStr == "on"
    }
    if err := db.UpsertDevice(
        database,
        deviceID,
        deviceToken,
        groupID,
        lockName,
        batt,
        online,
        nowUTC().Format(time.RFC3339),
    ); err != nil {
        http.Error(w, fmt.Sprintf("upsert device: %v", err), http.StatusBadRequest)
        return
    }
    w.WriteHeader(http.StatusNoContent)
}