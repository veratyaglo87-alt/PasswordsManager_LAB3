import base64
import json
import os
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_FILE = Path("vault.json")

def make_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))

class PasswordVault:
    def __init__(self, master_password: str):
        if VAULT_FILE.exists():
            data = json.loads(VAULT_FILE.read_text(encoding="utf-8"))
            self.salt = base64.b64decode(data["salt"])
            self.fernet = Fernet(make_key(master_password, self.salt))
            self.entries = json.loads(self.fernet.decrypt(data["vault"].encode()).decode())
        else:
            self.salt = os.urandom(16)
            self.fernet = Fernet(make_key(master_password, self.salt))
            self.entries = []

    def save(self):
        token = self.fernet.encrypt(json.dumps(self.entries, ensure_ascii=False).encode()).decode()
        VAULT_FILE.write_text(json.dumps({"salt": base64.b64encode(self.salt).decode(), "vault": token}), encoding="utf-8")

class PasswordManager:
    def __init__(self, root):
        self.root = root
        self.root.title("Менеджер паролей")
        self.root.geometry("560x420")
        menu = tk.Menu(root)
        file_menu = tk.Menu(menu, tearoff=False)
        file_menu.add_command(label="Выход", command=root.destroy)
        menu.add_cascade(label="Файл", menu=file_menu)
        view_menu = tk.Menu(menu, tearoff=False)
        for label, size in (("Компактный", "500x360"), ("Обычный", "560x420"), ("Широкий", "700x520")):
            view_menu.add_command(label=label, command=lambda s=size: root.geometry(s))
        self.allow_resize = tk.BooleanVar(value=True)
        view_menu.add_checkbutton(label="Изменять размер окна", variable=self.allow_resize,
                                  command=lambda: root.resizable(self.allow_resize.get(), self.allow_resize.get()))
        menu.add_cascade(label="Вид", menu=view_menu)
        root.config(menu=menu)
        password = simpledialog.askstring("Вход", "Мастер-пароль:", show="*", parent=root)
        if not password:
            root.destroy(); return
        if not VAULT_FILE.exists():
            confirmation = simpledialog.askstring("Подтверждение", "Повтори мастер-пароль:", show="*", parent=root)
            if confirmation != password:
                messagebox.showwarning("Пароль", "Пароли не совпали."); root.destroy(); return
        try:
            self.vault = PasswordVault(password)
        except (InvalidToken, KeyError, ValueError, OSError, json.JSONDecodeError):
            messagebox.showerror("Ошибка", "Не удалось открыть хранилище: неверный пароль или повреждённый файл.")
            root.destroy(); return
        self.site = ttk.Entry(root); self.site.pack(fill="x", padx=12, pady=6)
        self.login = ttk.Entry(root); self.login.pack(fill="x", padx=12, pady=6)
        self.secret = ttk.Entry(root, show="*"); self.secret.pack(fill="x", padx=12, pady=6)
        ttk.Button(root, text="Добавить запись", command=self.add).pack(pady=5)
        self.items = tk.Listbox(root); self.items.pack(fill="both", expand=True, padx=12, pady=6)
        self.refresh()
        ttk.Button(root, text="Показать пароль", command=self.show_selected).pack(pady=3)
        ttk.Button(root, text="Удалить запись", command=self.delete_selected).pack(pady=3)

    def show_selected(self):
        selection = self.items.curselection()
        if selection:
            item = self.vault.entries[selection[0]]
            messagebox.showinfo(item["site"], f"Логин: {item['login']}\nПароль: {item['password']}")

    def delete_selected(self):
        selection = self.items.curselection()
        if selection and messagebox.askyesno("Удаление", "Удалить выбранную запись?"):
            self.vault.entries.pop(selection[0])
            self.vault.save()
            self.refresh()

    def add(self):
        site, login, secret = self.site.get().strip(), self.login.get().strip(), self.secret.get()
        if not site or not login or not secret:
            messagebox.showwarning("Поля", "Заполни сайт, логин и пароль."); return
        self.vault.entries.append({"site": site, "login": login, "password": secret})
        try:
            self.vault.save(); self.refresh()
            self.site.delete(0, "end"); self.login.delete(0, "end"); self.secret.delete(0, "end")
        except OSError as error:
            messagebox.showerror("Сохранение", str(error))

    def refresh(self):
        self.items.delete(0, "end")
        for item in self.vault.entries:
            self.items.insert("end", f"{item['site']} — {item['login']}")

if __name__ == "__main__":
    window = tk.Tk(); PasswordManager(window); window.mainloop()
