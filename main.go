package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"Meow/db"
)

const (
	sessionCookie = "session"
	sessionSecret = "meow-session-secret-change-in-production"
)

var (
	database   *sql.DB
	tplMu      sync.RWMutex
	tplCache   map[string]*template.Template
)

func main() {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "data/app.db"
	}
	conn, err := db.Init(dbPath)
	if err != nil {
		log.Fatalf("db init: %v", err)
	}
	defer conn.Close()
	database = conn

	// Static files
	fs := http.FileServer(http.Dir("static"))
	http.Handle("/static/", http.StripPrefix("/static/", fs))

	// Pages (auth-required where noted)
	http.HandleFunc("/", handleHome)
	http.HandleFunc("/Login", handleLogin)
	http.HandleFunc("/Signup", handleSignup)
	http.HandleFunc("/Logout", handleLogout)
	http.HandleFunc("/Creategroup", handleCreateGroup)
	http.HandleFunc("/Joingroup", handleJoinGroup)
	http.HandleFunc("/Dashboard", HandlerDashboard)

	// Device API (no auth; device_id + device_token)
	http.HandleFunc("/api/device/check-user", HandlerDeviceCheckUser)
	http.HandleFunc("/api/device/send-otp", HandlerDeviceSendOTP)
	http.HandleFunc("/api/device/verify-otp", HandlerDeviceVerifyOTP)

	// Admin API (auth required)
	http.HandleFunc("/api/admin/overview", HandlerAdminOverview)
	http.HandleFunc("/api/admin/members", HandlerAdminMembers)
	http.HandleFunc("/api/admin/pending", HandlerAdminPending)
	http.HandleFunc("/api/admin/allmembers", HandlerAdminAllMembers)
	http.HandleFunc("/api/admin/set-status", HandlerAdminSetStatus)
	http.HandleFunc("/api/admin/approve", HandlerAdminApprove)
	http.HandleFunc("/api/admin/reject", HandlerAdminReject)
	http.HandleFunc("/api/admin/remove", HandlerAdminRemove)
	http.HandleFunc("/api/admin/set-role", HandlerAdminSetRole)
	http.HandleFunc("/api/admin/device", HandlerAdminDeviceUpsert)

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("Listening on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

// requireAuth returns the current user from the session cookie, or nil and writes error if not logged in.
func requireAuth(w http.ResponseWriter, r *http.Request) *db.User {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/Login", http.StatusFound)
		return nil
	}
	userID, ok := decodeSession(c.Value)
	if !ok || userID <= 0 {
		http.Redirect(w, r, "/Login", http.StatusFound)
		return nil
	}
	u, err := db.GetUserByID(database, userID)
	if err != nil || u == nil || !u.IsActive {
		clearSession(w)
		http.Redirect(w, r, "/Login", http.StatusFound)
		return nil
	}
	return u
}

func decodeSession(payload string) (int64, bool) {
	raw, err := base64.URLEncoding.DecodeString(payload)
	if err != nil || len(raw) < 1+sha256.Size {
		return 0, false
	}
	sep := strings.Index(string(raw), "|")
	if sep <= 0 {
		return 0, false
	}
	idStr := string(raw[:sep])
	sig := raw[sep+1:]
	mac := hmac.New(sha256.New, []byte(sessionSecret))
	mac.Write([]byte(idStr))
	expect := mac.Sum(nil)
	if !hmac.Equal(sig, expect) {
		return 0, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func setSession(w http.ResponseWriter, userID int64) {
	mac := hmac.New(sha256.New, []byte(sessionSecret))
	idStr := strconv.FormatInt(userID, 10)
	mac.Write([]byte(idStr))
	sig := mac.Sum(nil)
	payload := base64.URLEncoding.EncodeToString([]byte(idStr + "|" + string(sig)))
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: payload, Path: "/", MaxAge: 86400 * 7})
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
}

func renderTemplate(w http.ResponseWriter, path string, data interface{}) {
	tplMu.RLock()
	t := tplCache[path]
	tplMu.RUnlock()
	if t == nil {
		tplMu.Lock()
		t = tplCache[path]
		if t == nil {
			var err error
			t, err = template.ParseFiles(path)
			if err != nil {
				tplMu.Unlock()
				http.Error(w, fmt.Sprintf("template: %v", err), http.StatusInternalServerError)
				return
			}
			if tplCache == nil {
				tplCache = make(map[string]*template.Template)
			}
			tplCache[path] = t
		}
		tplMu.Unlock()
	}
	if err := t.Execute(w, data); err != nil {
		http.Error(w, fmt.Sprintf("render: %v", err), http.StatusInternalServerError)
	}
}

func handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	u := requireAuth(w, r)
	if u == nil {
		return
	}
	renderTemplate(w, "templates/index.html", map[string]interface{}{
		"Username": u.Username,
		"Role":     u.Role,
		"IsAdmin":  u.Role == db.RoleAdmin,
	})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		renderTemplate(w, "templates/login.html", nil)
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		identifier := r.FormValue("identifier")
		password := r.FormValue("password")
		u, err := db.AuthenticateUser(database, identifier, password)
		if err != nil || u == nil {
			http.Redirect(w, r, "/Login", http.StatusFound)
			return
		}
		setSession(w, u.ID)
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func handleSignup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		renderTemplate(w, "templates/signup.html", nil)
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		username := r.FormValue("username")
		email := r.FormValue("email")
		password := r.FormValue("password")
		firstName := r.FormValue("first_name")
		lastName := r.FormValue("last_name")
		phone := r.FormValue("phone")
		_, err := db.CreateUser(database, username, email, password, db.RoleUser, sql.NullInt64{}, firstName, lastName, phone, db.StatusPending, "")
		if err != nil {
			http.Error(w, fmt.Sprintf("signup: %v", err), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/Login", http.StatusFound)
		return
	}
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clearSession(w)
	http.Redirect(w, r, "/Login", http.StatusFound)
}

func handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	u := requireAuth(w, r)
	if u == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		renderTemplate(w, "templates/Creategroup.html", nil)
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		name := r.FormValue("group_name")
		groupPassword := r.FormValue("group_password")
		description := r.FormValue("description")
		groupID, err := db.CreateGroup(database, name, description, groupPassword)
		if err != nil {
			http.Error(w, fmt.Sprintf("create group: %v", err), http.StatusBadRequest)
			return
		}
		if err := db.SetUserGroup(database, u.ID, sql.NullInt64{Int64: groupID, Valid: true}); err != nil {
			http.Error(w, fmt.Sprintf("set group: %v", err), http.StatusInternalServerError)
			return
		}
		if err := db.UpdateUserRole(database, u.ID, groupID, db.RoleAdmin); err != nil {
			http.Error(w, fmt.Sprintf("set role: %v", err), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func handleJoinGroup(w http.ResponseWriter, r *http.Request) {
	u := requireAuth(w, r)
	if u == nil {
		return
	}
	switch r.Method {
	case http.MethodGet:
		renderTemplate(w, "templates/Joingroup.html", nil)
		return
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		groupPassword := r.FormValue("group_password")
		grp, err := db.GetGroupByPassword(database, groupPassword)
		if err != nil || grp == nil {
			http.Error(w, "invalid group password", http.StatusBadRequest)
			return
		}
		if err := db.SetUserGroup(database, u.ID, sql.NullInt64{Int64: grp.ID, Valid: true}); err != nil {
			http.Error(w, fmt.Sprintf("join group: %v", err), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}
