import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

class RSAApp:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA Шифрование")
        self.root.geometry("500x400")
        
        self.private_key = None
        self.public_key = None
        
        # Кнопки
        tk.Button(root, text="1. Сгенерировать ключи RSA", command=self.generate_keys, height=2).pack(pady=5)
        tk.Button(root, text="2. Экспортировать ключи в XML", command=self.export_keys, height=2).pack(pady=5)
        tk.Button(root, text="3. Импортировать ключи из XML", command=self.import_keys, height=2).pack(pady=5)
        tk.Button(root, text="4. Зашифровать файл (открытым ключом)", command=self.encrypt_file, height=2).pack(pady=5)
        tk.Button(root, text="5. Расшифровать файл (закрытым ключом)", command=self.decrypt_file, height=2).pack(pady=5)
        tk.Button(root, text="6. Показать ключи", command=self.show_keys, height=2).pack(pady=5)
        tk.Button(root, text="Выход", command=root.quit, height=2).pack(pady=5)
        
        self.status = tk.Label(root, text="Готов", fg="green")
        self.status.pack(pady=10)
    
    def generate_keys(self):
        try:
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            self.public_key = self.private_key.public_key()
            self.status.config(text="Ключи успешно сгенерированы", fg="green")
            messagebox.showinfo("Успех", "Ключи RSA сгенерированы")
        except Exception as e:
            self.status.config(text=f"Ошибка: {e}", fg="red")
            messagebox.showerror("Ошибка", str(e))
    
    def export_keys(self):
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Предупреждение", "Сначала сгенерируйте ключи")
            return
        
        try:
            pub_filename = filedialog.asksaveasfilename(
                title="Сохранить открытый ключ",
                defaultextension=".xml",
                filetypes=[("XML files", "*.xml")]
            )
            if pub_filename:
                pem = self.public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                with open(pub_filename, 'wb') as f:
                    f.write(pem)
            
            priv_filename = filedialog.asksaveasfilename(
                title="Сохранить закрытый ключ",
                defaultextension=".xml",
                filetypes=[("XML files", "*.xml")]
            )
            if priv_filename:
                pem = self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
                with open(priv_filename, 'wb') as f:
                    f.write(pem)
            
            self.status.config(text="Ключи экспортированы", fg="green")
            messagebox.showinfo("Успех", "Ключи сохранены")
        except Exception as e:
            self.status.config(text=f"Ошибка: {e}", fg="red")
            messagebox.showerror("Ошибка", str(e))
    
    def import_keys(self):
        try:
            pub_filename = filedialog.askopenfilename(
                title="Выберите файл открытого ключа",
                filetypes=[("XML files", "*.xml")]
            )
            if pub_filename:
                with open(pub_filename, 'rb') as f:
                    pem = f.read()
                self.public_key = serialization.load_pem_public_key(
                    pem,
                    backend=default_backend()
                )
        
            priv_filename = filedialog.askopenfilename(
                title="Выберите файл закрытого ключа",
                filetypes=[("XML files", "*.xml")]
            )
            if priv_filename:
                with open(priv_filename, 'rb') as f:
                    pem = f.read()
                self.private_key = serialization.load_pem_private_key(
                    pem,
                    password=None,
                    backend=default_backend()
                )
            
            self.status.config(text="Ключи импортированы", fg="green")
            messagebox.showinfo("Успех", "Ключи загружены")
        except Exception as e:
            self.status.config(text=f"Ошибка: {e}", fg="red")
            messagebox.showerror("Ошибка", str(e))
    
    def encrypt_file(self):           
        if not self.public_key:
            messagebox.showwarning("Предупреждение", "Нет открытого ключа")
            return
        
        try:
            input_file = filedialog.askopenfilename(title="Выберите файл для шифрования")
            if not input_file:
                return
            
            output_file = filedialog.asksaveasfilename(
                title="Сохранить зашифрованный файл",
                defaultextension=".enc"
            )
            if not output_file:
                return
            
            with open(input_file, 'rb') as f:
                data = f.read()
            
            chunk_size = 190 
            encrypted_data = b''
            
            for i in range(0, len(data), chunk_size):
                chunk = data[i:i + chunk_size]
                encrypted_chunk = self.public_key.encrypt(
                    chunk,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                encrypted_data += encrypted_chunk
            
            with open(output_file, 'wb') as f:
                f.write(encrypted_data)
            
            self.status.config(text="Файл зашифрован", fg="green")
            messagebox.showinfo("Успех", f"Файл зашифрован\nРазмер исходного: {len(data)} байт\nРазмер зашифрованного: {len(encrypted_data)} байт")
        except Exception as e:
            self.status.config(text=f"Ошибка: {e}", fg="red")
            messagebox.showerror("Ошибка", str(e))
    
    def decrypt_file(self):
        if not self.private_key:
            messagebox.showwarning("Предупреждение", "Нет закрытого ключа")
            return
        
        try:
            input_file = filedialog.askopenfilename(title="Выберите файл для расшифровки")
            if not input_file:
                return
            
            output_file = filedialog.asksaveasfilename(
                title="Сохранить расшифрованный файл",
                defaultextension=".txt"
            )
            if not output_file:
                return
            
            with open(input_file, 'rb') as f:
                encrypted_data = f.read()
            
            block_size = 256
            decrypted_data = b''
            
            for i in range(0, len(encrypted_data), block_size):
                chunk = encrypted_data[i:i + block_size]
                decrypted_chunk = self.private_key.decrypt(
                    chunk,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                decrypted_data += decrypted_chunk
            
            with open(output_file, 'wb') as f:
                f.write(decrypted_data)
            
            self.status.config(text="Файл расшифрован", fg="green")
            messagebox.showinfo("Успех", f"Файл расшифрован\nРазмер: {len(decrypted_data)} байт")
        except Exception as e:
            self.status.config(text=f"Ошибка: {e}", fg="red")
            messagebox.showerror("Ошибка", str(e))
    
    def show_keys(self):
        """Показать ключи"""
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Предупреждение", "Нет ключей")
            return
        
        pub_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        priv_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        messagebox.showinfo("Ключи", f"ОТКРЫТЫЙ КЛЮЧ:\n{pub_pem[:200]}...\n\nЗАКРЫТЫЙ КЛЮЧ:\n{priv_pem[:200]}...")

if __name__ == "__main__":
    root = tk.Tk()
    app = RSAApp(root)
    root.mainloop()