import json
import os
from datetime import datetime
from typing import Dict, List, Optional

class Database:
    def __init__(self, base_dir: str):
        self.base_dir = base_dir
        self.users_file = os.path.join(base_dir, "users.json")
        self.history_file = os.path.join(base_dir, "history.json")
        self.contacts_file = os.path.join(base_dir, "contacts.json")
        self.initialize_files()
    
    def initialize_files(self):
        """Initialize database files if they don't exist."""
        # Initialize users.json
        if not os.path.exists(self.users_file):
            from werkzeug.security import generate_password_hash
            default_users = {
                "admin": {
                    "password": generate_password_hash("admin123"),
                    "email": "admin@smartshield.com",
                    "role": "admin",
                    "created_at": datetime.now().isoformat(),
                    "is_active": True
                }
            }
            self.save_users(default_users)
        else:
            # Migrate old format to new format
            self.migrate_users_format()
            # Clean up fake users
            self.cleanup_fake_users()
        
        # Initialize history.json
        if not os.path.exists(self.history_file):
            self.save_history({})
        
        # Initialize contacts.json
        if not os.path.exists(self.contacts_file):
            self.save_contacts([])
    
    def load_users(self) -> Dict:
        """Load users from JSON file."""
        try:
            with open(self.users_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading users: {e}")
            return {}
    
    def save_users(self, users: Dict):
        """Save users to JSON file."""
        try:
            with open(self.users_file, "w", encoding="utf-8") as f:
                json.dump(users, f, indent=2)
        except Exception as e:
            print(f"Error saving users: {e}")
    
    def load_history(self) -> Dict:
        """Load history from JSON file."""
        try:
            with open(self.history_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading history: {e}")
            return {}
    
    def save_history(self, history: Dict):
        """Save history to JSON file."""
        try:
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(history, f, indent=2)
        except Exception as e:
            print(f"Error saving history: {e}")
    
    def load_contacts(self) -> List:
        """Load contact messages from JSON file."""
        try:
            with open(self.contacts_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading contacts: {e}")
            return []
    
    def save_contacts(self, contacts: List):
        """Save contact messages to JSON file."""
        try:
            with open(self.contacts_file, "w", encoding="utf-8") as f:
                json.dump(contacts, f, indent=2)
        except Exception as e:
            print(f"Error saving contacts: {e}")
    
    def add_user(self, username: str, password: str, email: str) -> bool:
        """Add a new user."""
        users = self.load_users()
        if username in users:
            return False
        
        users[username] = {
            "password": password,
            "email": email,
            "role": "user",
            "created_at": datetime.now().isoformat(),
            "is_active": True
        }
        self.save_users(users)
        return True
    
    def delete_user(self, username: str) -> bool:
        """Delete a user."""
        users = self.load_users()
        if username not in users or users[username]["role"] == "admin":
            return False
        
        del users[username]
        self.save_users(users)
        
        # Also delete user's history
        history = self.load_history()
        if username in history:
            del history[username]
            self.save_history(history)
        
        return True
    
    def get_user(self, username: str) -> Optional[Dict]:
        """Get user details."""
        users = self.load_users()
        return users.get(username)
    
    def update_user_status(self, username: str, is_active: bool) -> bool:
        """Update user active status."""
        users = self.load_users()
        if username not in users:
            return False
        
        users[username]["is_active"] = is_active
        self.save_users(users)
        return True
    
    def add_history_entry(self, username: str, url: str, result: str, details: Dict):
        """Add a history entry for a user."""
        history = self.load_history()
        if username not in history:
            history[username] = []
        
        entry = {
            "url": url,
            "result": result,
            "details": details,
            "timestamp": datetime.now().isoformat()
        }
        
        history[username].append(entry)
        
        # Keep only last 50 entries per user
        if len(history[username]) > 50:
            history[username] = history[username][-50:]
        
        self.save_history(history)
    
    def get_user_history(self, username: str) -> List:
        """Get history for a specific user."""
        history = self.load_history()
        return history.get(username, [])
    
    def clear_user_history(self, username: str) -> bool:
        """Clear history for a specific user."""
        history = self.load_history()
        if username in history:
            history[username] = []
            self.save_history(history)
            return True
        return False
    
    def clear_all_history(self) -> bool:
        """Clear all history."""
        self.save_history({})
        return True
    
    def get_all_history(self) -> List:
        """Get all history entries for admin view."""
        history = self.load_history()
        all_entries = []
        for username, user_history in history.items():
            for entry in user_history:
                entry_copy = entry.copy()
                entry_copy['user'] = username
                all_entries.append(entry_copy)
        
        # Sort by timestamp (newest first)
        all_entries.sort(key=lambda x: x['timestamp'], reverse=True)
        return all_entries
    
    def add_contact_message(self, name: str, email: str, subject: str, message: str):
        """Add a contact message."""
        contacts = self.load_contacts()
        
        contact_entry = {
            "name": name,
            "email": email,
            "subject": subject,
            "message": message,
            "timestamp": datetime.now().isoformat(),
            "read": False
        }
        
        contacts.append(contact_entry)
        self.save_contacts(contacts)
    
    def get_contact_messages(self) -> List:
        """Get all contact messages."""
        return self.load_contacts()
    
    def mark_contact_read(self, index: int) -> bool:
        """Mark a contact message as read."""
        contacts = self.load_contacts()
        if 0 <= index < len(contacts):
            contacts[index]["read"] = True
            self.save_contacts(contacts)
            return True
        return False
    
    def delete_contact_message(self, index: int) -> bool:
        """Delete a contact message."""
        contacts = self.load_contacts()
        if 0 <= index < len(contacts):
            contacts.pop(index)
            self.save_contacts(contacts)
            return True
        return False
    
    def migrate_users_format(self):
        """Migrate old user format (string password) to new format (dict with user details)."""
        users = self.load_users()
        migrated = False

        for username, user_data in users.items():
            # Check if user_data is a string (old format)
            if isinstance(user_data, str):
                # Convert to new format
                users[username] = {
                    "password": user_data,  # This is the hashed password
                    "email": f"{username}@smartshield.com",  # Default email
                    "role": "admin" if username == "admin" else "user",
                    "created_at": datetime.now().isoformat(),
                    "is_active": True
                }
                migrated = True

        if migrated:
            self.save_users(users)
            print("User data format migrated successfully.")

    def cleanup_fake_users(self):
        """Remove fake users that were created for testing."""
        users = self.load_users()
        fake_users = ["YOGESH", "yogesh", "test", "demo", "user"]
        cleaned = False
        
        for fake_user in fake_users:
            if fake_user in users and users[fake_user]["role"] != "admin":
                del users[fake_user]
                cleaned = True
                print(f"Removed fake user: {fake_user}")
        
        if cleaned:
            self.save_users(users)
            print("Fake users cleaned up successfully.")

    def get_all_users(self) -> List[Dict]:
        """Get all users with their details."""
        users = self.load_users()
        user_list = []
        for username, user_data in users.items():
            user_list.append({
                "username": username,
                "email": user_data.get("email", ""),
                "role": user_data.get("role", "user"),
                "created_at": user_data.get("created_at", ""),
                "is_active": user_data.get("is_active", True)
            })
        return user_list
