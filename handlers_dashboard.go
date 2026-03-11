package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	"Meow/db"
)

// HandlerDashboard serves the admin UI (tabs scaffolded; Overview live).
func HandlerDashboard(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	renderTemplate(w, "templates/dashboard.html", nil)
}

// HandlerAdminOverview returns device + group snapshot for tab 1.
func HandlerAdminOverview(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	groupID := sess.GroupID
	if !groupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	grp, err := db.GetGroupByID(database, groupID.Int64)
	if err != nil {
		http.Error(w, fmt.Sprintf("load group: %v", err), http.StatusInternalServerError)
		return
	}
	device, err := db.GetDeviceByGroup(database, groupID.Int64)
	if err != nil {
		http.Error(w, fmt.Sprintf("load device: %v", err), http.StatusInternalServerError)
		return
	}

	resp := map[string]any{
		"group_code":  "",
		"online":      false,
		"last_seen":   "",
		"battery_pct": nil,
		"lock_name":   "",
	}
	if grp != nil {
		resp["group_code"] = grp.GroupCode
	}
	if device != nil {
		resp["online"] = device.Online
		resp["last_seen"] = device.LastSeen.String
		if device.BatteryPct.Valid {
			resp["battery_pct"] = device.BatteryPct.Int64
		}
		if device.LockName.Valid {
			resp["lock_name"] = device.LockName.String
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func HandlerAdminMembers(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	users, err := db.ListUsersByStatuses(database, sess.GroupID.Int64, []string{db.StatusActive})
	if err != nil {
		http.Error(w, fmt.Sprintf("list members: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(slimUsers(users))
}

func HandlerAdminPending(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	users, err := db.ListUsersByStatuses(database, sess.GroupID.Int64, []string{db.StatusPending})
	if err != nil {
		http.Error(w, fmt.Sprintf("list pending: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(slimUsers(users))
}

func HandlerAdminAllMembers(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	users, err := db.ListUsersByGroup(database, sess.GroupID.Int64)
	if err != nil {
		http.Error(w, fmt.Sprintf("list all members: %v", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(slimUsers(users))
}

type SlimUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Phone     string `json:"phone"`
	Status    string `json:"status"`
	Role      string `json:"role"`
	GroupID   *int64 `json:"group_id,omitempty"`
	CreatedAt string `json:"created_at"`
}

func slimUsers(users []db.User) []SlimUser {
	out := make([]SlimUser, 0, len(users))
	for _, u := range users {
		var gidPtr *int64
		if u.GroupID.Valid {
			val := u.GroupID.Int64
			gidPtr = &val
		}
		out = append(out, SlimUser{
			ID:        u.ID,
			FirstName: u.FirstName,
			LastName:  u.LastName,
			Phone:     u.Phone,
			Status:    u.Status,
			Role:      u.Role,
			GroupID:   gidPtr,
			CreatedAt: u.CreatedAt,
		})
	}
	return out
}

func HandlerAdminApprove(w http.ResponseWriter, r *http.Request) {
	handleStatusChange(w, r, db.StatusActive)
}

func HandlerAdminReject(w http.ResponseWriter, r *http.Request) {
	handleDelete(w, r)
}

func HandlerAdminRemove(w http.ResponseWriter, r *http.Request) {
	handleDelete(w, r)
}

func HandlerAdminSetRole(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}
	userID, err := parseIDParam(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	role := r.FormValue("role")
	if err := db.UpdateUserRole(database, userID, sess.GroupID.Int64, role); err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "User not found in group", http.StatusNotFound)
			return
		}
		http.Error(w, fmt.Sprintf("update role: %v", err), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandlerAdminSetStatus updates a user's status (pending/active/disabled) within the admin's group.
func HandlerAdminSetStatus(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	userID, err := parseIDParam(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	status := r.FormValue("status")
	if status != db.StatusActive && status != db.StatusPending && status != db.StatusDisabled {
		http.Error(w, "invalid status", http.StatusBadRequest)
		return
	}

	// Ensure the target user actually belongs to the admin's group.
	u, err := db.GetUserByID(database, userID)
	if err != nil {
		http.Error(w, fmt.Sprintf("load user: %v", err), http.StatusInternalServerError)
		return
	}
	if u == nil || !u.GroupID.Valid || u.GroupID.Int64 != sess.GroupID.Int64 {
		http.Error(w, "User not found in group", http.StatusNotFound)
		return
	}

	// Temporary debug logging before and after status update.
	log.Printf("SetStatus BEFORE user_id=%d status=%s is_active=%v new_status=%s",
		u.ID, u.Status, u.IsActive, status)

	if err := db.SetUserStatus(database, userID, status); err != nil {
		http.Error(w, fmt.Sprintf("update status: %v", err), http.StatusInternalServerError)
		return
	}

	// Reload user to confirm persisted values.
	u2, err := db.GetUserByID(database, userID)
	if err == nil && u2 != nil {
		log.Printf("SetStatus AFTER  user_id=%d status=%s is_active=%v",
			u2.ID, u2.Status, u2.IsActive)
	}
	w.WriteHeader(http.StatusNoContent)
}

func handleStatusChange(w http.ResponseWriter, r *http.Request, targetStatus string) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}

	userID, err := parseIDParam(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := db.UpdateUserStatus(database, userID, sess.GroupID.Int64, targetStatus); err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "User not found in group", http.StatusNotFound)
			return
		}
		http.Error(w, fmt.Sprintf("update status: %v", err), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func handleDelete(w http.ResponseWriter, r *http.Request) {
	sess := requireAuth(w, r)
	if sess == nil {
		return
	}
	if sess.Role != db.RoleAdmin {
		http.Error(w, "Admins only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !sess.GroupID.Valid {
		http.Error(w, "Admin is not linked to a group", http.StatusBadRequest)
		return
	}
	userID, err := parseIDParam(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := db.DeleteUserInGroup(database, userID, sess.GroupID.Int64); err != nil {
		if err == sql.ErrNoRows {
			http.Error(w, "User not found in group", http.StatusNotFound)
			return
		}
		http.Error(w, fmt.Sprintf("delete user: %v", err), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseIDParam(r *http.Request) (int64, error) {
	if err := r.ParseForm(); err != nil {
		return 0, fmt.Errorf("parse form: %w", err)
	}
	idStr := r.FormValue("user_id")
	var id int64
	_, err := fmt.Sscanf(idStr, "%d", &id)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid user_id")
	}
	return id, nil
}
