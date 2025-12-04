import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import random
import hashlib
import json
import os
import threading


class ElGamalSignature:
    """Lớp triển khai chữ ký số ElGamal (Giữ nguyên logic)"""

    @staticmethod
    def is_prime(n, k=5):
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False

        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
        for p in small_primes:
            if n % p == 0 and n != p:
                return False

        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        for _ in range(k):
            a = random.randrange(2, n - 1)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    @staticmethod
    def generate_prime(bits):
        while True:
            p = random.getrandbits(bits)
            p |= (1 << bits - 1) | 1
            if ElGamalSignature.is_prime(p):
                return p

    @staticmethod
    def find_generator(p):
        for g in range(2, min(100, p)):
            if pow(g, 2, p) != 1 and pow(g, (p - 1) // 2, p) != 1:
                return g
        return 2

    @staticmethod
    def generate_keys(bits=256):
        p = ElGamalSignature.generate_prime(bits)
        g = ElGamalSignature.find_generator(p)
        x = random.randint(2, p - 2)
        y = pow(g, x, p)
        return {
            'public': {'p': p, 'g': g, 'y': y},
            'private': {'p': p, 'g': g, 'x': x}
        }

    @staticmethod
    def hash_message(message):
        return int(hashlib.sha256(message.encode()).hexdigest(), 16)

    @staticmethod
    def sign(message, private_key):
        p = private_key['p']
        g = private_key['g']
        x = private_key['x']
        m = ElGamalSignature.hash_message(message)
        while True:
            k = random.randint(2, p - 2)
            if ElGamalSignature.gcd(k, p - 1) == 1:
                break
        r = pow(g, k, p)
        k_inv = ElGamalSignature.mod_inverse(k, p - 1)
        s = (k_inv * (m - x * r)) % (p - 1)
        return {'r': r, 's': s}

    @staticmethod
    def verify(message, signature, public_key):
        p = public_key['p']
        g = public_key['g']
        y = public_key['y']
        r = signature['r']
        s = signature['s']
        if not (0 < r < p):
            return False
        m = ElGamalSignature.hash_message(message)
        v1 = pow(g, m, p)
        v2 = (pow(y, r, p) * pow(r, s, p)) % p
        return v1 == v2

    @staticmethod
    def gcd(a, b):
        while b:
            a, b = b, a % b
        return a

    @staticmethod
    def mod_inverse(a, m):
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y

        gcd, x, _ = extended_gcd(a % m, m)
        if gcd != 1:
            raise Exception('Nghịch đảo modulo không tồn tại')
        return (x % m + m) % m


class ElGamalGUI:
    """Giao diện chính (Đã tối ưu kích thước)"""

    def __init__(self, root):
        self.root = root
        self.root.title("Chữ ký số ElGamal")
        self.root.geometry("700x600")

        # Style chung cho nút nhỏ
        self.btn_style = {"font": ("Arial", 10), "padx": 10, "pady": 2}
        self.lbl_font = ("Arial", 10, "bold")

        # Dữ liệu nội bộ (chủ yếu dùng cho tab 1)
        self.generated_public_key = None
        self.generated_private_key = None

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill='both', expand=True, padx=5, pady=5)

        self.create_key_generation_tab()
        self.create_signing_tab()
        self.create_verification_tab()

    def create_key_generation_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="1. Tạo Khóa")

        tk.Label(tab, text="TẠO CẶP KHÓA", font=("Arial", 14, "bold")).pack(pady=10)

        # Chọn độ dài khóa
        key_frame = tk.Frame(tab)
        key_frame.pack(pady=5)
        tk.Label(key_frame, text="Độ dài (bits):", font=("Arial", 10)).pack(side='left', padx=5)
        self.key_size_var = tk.StringVar(value="128")
        ttk.Combobox(key_frame, textvariable=self.key_size_var, values=["64", "128", "256", "512"],
                     state='readonly', width=8).pack(side='left', padx=5)

        tk.Button(tab, text="Tạo Khóa Mới", command=self.generate_keys,
                  bg="#4CAF50", fg="white", **self.btn_style).pack(pady=10)

        # Thanh tiến trình
        self.progress_frame = tk.Frame(tab)
        self.progress_label = tk.Label(self.progress_frame, text="", font=("Arial", 9))
        self.progress_label.pack()
        self.progress_bar = ttk.Progressbar(self.progress_frame, mode='indeterminate', length=200)

        # Hiển thị khóa
        display_frame = tk.Frame(tab)
        display_frame.pack(fill='both', expand=True, padx=10, pady=5)

        # Public Key
        tk.Label(display_frame, text="Khóa Công Khai (Public Key):", font=self.lbl_font).pack(anchor='w')
        self.gen_public_key_text = tk.Text(display_frame, height=7, wrap='word', font=("Courier", 9))
        self.gen_public_key_text.pack(fill='x', pady=2)

        p_btn_frame = tk.Frame(display_frame)
        p_btn_frame.pack(fill='x', pady=2)
        tk.Button(p_btn_frame, text="Copy", command=lambda: self.copy_to_clipboard(self.gen_public_key_text),
                  bg="#00BCD4", fg="white", font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(p_btn_frame, text="Lưu File", command=self.save_gen_public_key, bg="#2196F3", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left', padx=5)

        # Private Key
        tk.Label(display_frame, text="Khóa Bí Mật (Private Key):", font=self.lbl_font).pack(anchor='w', pady=(10, 0))
        self.gen_private_key_text = tk.Text(display_frame, height=7, wrap='word', font=("Courier", 9))
        self.gen_private_key_text.pack(fill='x', pady=2)

        s_btn_frame = tk.Frame(display_frame)
        s_btn_frame.pack(fill='x', pady=2)
        tk.Button(s_btn_frame, text="Copy", command=lambda: self.copy_to_clipboard(self.gen_private_key_text),
                  bg="#FFC107", fg="white", font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(s_btn_frame, text="Lưu File", command=self.save_gen_private_key, bg="#FF9800", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left', padx=5)

    def create_signing_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="2. Ký Văn Bản")

        tk.Label(tab, text="KÝ VĂN BẢN", font=("Arial", 14, "bold")).pack(pady=10)

        # KHU VỰC NHẬP KHÓA BÍ MẬT (MỚI)
        key_frame = tk.LabelFrame(tab, text="Khóa Bí Mật (Dán khóa JSON vào đây)", font=("Arial", 10, "bold"), padx=5,
                                  pady=5)
        key_frame.pack(fill='x', padx=10, pady=5)

        btn_key_frame = tk.Frame(key_frame)
        btn_key_frame.pack(anchor='w', pady=2)
        tk.Button(btn_key_frame, text="📁 Tải từ File", command=self.load_private_key_to_box, bg="#FF9800", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(btn_key_frame, text="📋 Dán từ Clipboard",
                  command=lambda: self.paste_from_clipboard(self.sign_private_key_text), bg="#FFC107", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left', padx=5)

        self.sign_private_key_text = tk.Text(key_frame, height=5, wrap='word', font=("Courier", 9))
        self.sign_private_key_text.pack(fill='x', pady=2)

        # Khu vực văn bản cần ký
        msg_frame = tk.LabelFrame(tab, text="Nội dung cần ký", font=("Arial", 10, "bold"), padx=5, pady=5)
        msg_frame.pack(fill='both', padx=10, pady=5)

        btn_msg_frame = tk.Frame(msg_frame)
        btn_msg_frame.pack(anchor='w', pady=2)
        tk.Button(btn_msg_frame, text="Chọn File Văn Bản", command=self.load_file_to_sign, bg="#9C27B0", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left')
        self.file_to_sign_label = tk.Label(btn_msg_frame, text="", fg="gray", font=("Arial", 9))
        self.file_to_sign_label.pack(side='left', padx=5)

        self.message_text = tk.Text(msg_frame, height=5, wrap='word', font=("Arial", 10))
        self.message_text.pack(fill='both', expand=True, pady=2)

        # Nút Ký
        tk.Button(tab, text="▼ THỰC HIỆN KÝ ▼", command=self.sign_message, bg="#4CAF50", fg="white",
                  **self.btn_style).pack(pady=5)

        # Khu vực Chữ ký
        sig_frame = tk.LabelFrame(tab, text="Kết quả Chữ ký (JSON)", font=("Arial", 10, "bold"), padx=5, pady=5)
        sig_frame.pack(fill='x', padx=10, pady=5)

        self.signature_result_text = tk.Text(sig_frame, height=5, wrap='word', font=("Courier", 9))
        self.signature_result_text.pack(fill='x', pady=2)

        res_btn_frame = tk.Frame(sig_frame)
        res_btn_frame.pack(anchor='w', pady=2)
        tk.Button(res_btn_frame, text="Copy", command=lambda: self.copy_to_clipboard(self.signature_result_text),
                  bg="#00BCD4", fg="white", font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(res_btn_frame, text="Lưu File", command=self.save_signature, bg="#2196F3", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left', padx=5)

    def create_verification_tab(self):
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="3. Kiểm Tra")

        tk.Label(tab, text="KIỂM TRA CHỮ KÝ", font=("Arial", 14, "bold")).pack(pady=10)

        # KHU VỰC NHẬP KHÓA CÔNG KHAI (MỚI)
        key_frame = tk.LabelFrame(tab, text="Khóa Công Khai (Dán khóa JSON vào đây)", font=("Arial", 10, "bold"),
                                  padx=5, pady=5)
        key_frame.pack(fill='x', padx=10, pady=5)

        btn_key_frame = tk.Frame(key_frame)
        btn_key_frame.pack(anchor='w', pady=2)
        tk.Button(btn_key_frame, text="📁 Tải từ File", command=self.load_public_key_to_box, bg="#2196F3", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(btn_key_frame, text="📋 Dán từ Clipboard",
                  command=lambda: self.paste_from_clipboard(self.verify_public_key_text), bg="#00BCD4", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left', padx=5)

        self.verify_public_key_text = tk.Text(key_frame, height=5, wrap='word', font=("Courier", 9))
        self.verify_public_key_text.pack(fill='x', pady=2)

        # Văn bản gốc
        msg_frame = tk.LabelFrame(tab, text="Văn bản gốc", font=("Arial", 10, "bold"), padx=5, pady=5)
        msg_frame.pack(fill='both', padx=10, pady=5)

        tk.Button(msg_frame, text="Chọn File Văn Bản", command=self.load_file_to_verify, bg="#9C27B0", fg="white",
                  font=("Arial", 9), padx=5).pack(anchor='w', pady=2)
        self.verify_message_text = tk.Text(msg_frame, height=4, wrap='word', font=("Arial", 10))
        self.verify_message_text.pack(fill='both', expand=True, pady=2)

        # Chữ ký cần kiểm tra
        sig_frame = tk.LabelFrame(tab, text="Chữ ký cần kiểm tra (JSON)", font=("Arial", 10, "bold"), padx=5, pady=5)
        sig_frame.pack(fill='x', padx=10, pady=5)

        btn_sig_frame = tk.Frame(sig_frame)
        btn_sig_frame.pack(anchor='w', pady=2)
        tk.Button(btn_sig_frame, text="📁 Tải File", command=self.load_signature_to_box, bg="#795548", fg="white",
                  font=("Arial", 9), padx=5).pack(side='left')
        tk.Button(btn_sig_frame, text="📋 Dán", command=lambda: self.paste_from_clipboard(self.verify_signature_input),
                  bg="#8D6E63", fg="white", font=("Arial", 9), padx=5).pack(side='left', padx=5)

        self.verify_signature_input = tk.Text(sig_frame, height=4, wrap='word', font=("Courier", 9))
        self.verify_signature_input.pack(fill='x', pady=2)

        # Nút kiểm tra
        tk.Button(tab, text="▼ KIỂM TRA ▼", command=self.verify_signature, bg="#4CAF50", fg="white",
                  **self.btn_style).pack(pady=5)

        self.result_label = tk.Label(tab, text="", font=("Arial", 11, "bold"))
        self.result_label.pack(pady=5)

    # --- HÀM COPY VÀ DÁN TỪ BẢNG NHỚ TẠM ---
    def copy_to_clipboard(self, text_widget):
        data = text_widget.get(1.0, tk.END).strip()
        if data:
            self.root.clipboard_clear()
            self.root.clipboard_append(data)
            messagebox.showinfo("Thông báo", "Đã copy vào bộ nhớ đệm!")

    def paste_from_clipboard(self, text_widget):
        try:
            data = self.root.clipboard_get()
            text_widget.delete(1.0, tk.END)
            text_widget.insert(1.0, data)
        except:
            pass

    # --- LOGIC TAB 1: TẠO KHÓA ---
    def generate_keys_thread(self, bits):
        try:
            keys = ElGamalSignature.generate_keys(bits)
            self.generated_public_key = keys['public']
            self.generated_private_key = keys['private']
            self.root.after(0, self.display_keys_tab1)
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("Lỗi", str(e)))
        finally:
            self.root.after(0, self.hide_progress)

    def generate_keys(self):
        bits = int(self.key_size_var.get())
        self.progress_label.config(text="Đang xử lý...")
        self.progress_frame.pack(pady=5)
        self.progress_bar.pack(pady=5)
        self.progress_bar.start(10)

        thread = threading.Thread(target=self.generate_keys_thread, args=(bits,))
        thread.daemon = True
        thread.start()

    def hide_progress(self):
        self.progress_bar.stop()
        self.progress_frame.pack_forget()

    def display_keys_tab1(self):
        self.gen_public_key_text.delete(1.0, tk.END)
        self.gen_public_key_text.insert(1.0, json.dumps(self.generated_public_key, indent=4))

        self.gen_private_key_text.delete(1.0, tk.END)
        self.gen_private_key_text.insert(1.0, json.dumps(self.generated_private_key, indent=4))
        messagebox.showinfo("Xong", "Đã tạo cặp khóa mới!")

    def save_gen_public_key(self):
        self.save_to_file(self.generated_public_key)

    def save_gen_private_key(self):
        self.save_to_file(self.generated_private_key)

    def save_to_file(self, data):
        if not data: return
        filename = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if filename:
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)

    # --- LOGIC TAB 2: KÝ VĂN BẢN ---
    def load_private_key_to_box(self):
        content = self.load_file_content()
        if content:
            self.sign_private_key_text.delete(1.0, tk.END)
            self.sign_private_key_text.insert(1.0, content)

    def load_file_to_sign(self):
        filename = filedialog.askopenfilename()
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    self.message_text.delete(1.0, tk.END)
                    self.message_text.insert(1.0, f.read())
                self.file_to_sign_label.config(text=os.path.basename(filename))
            except:
                messagebox.showerror("Lỗi", "Không đọc được file")

    def sign_message(self):
        # Lấy khóa từ ô text box (quan trọng)
        key_str = self.sign_private_key_text.get(1.0, tk.END).strip()
        if not key_str:
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập/dán khóa bí mật!")
            return

        try:
            private_key = json.loads(key_str)
        except:
            messagebox.showerror("Lỗi", "Định dạng khóa bí mật không hợp lệ (Phải là JSON)!")
            return

        msg = self.message_text.get(1.0, tk.END).strip()
        if not msg:
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập nội dung cần ký!")
            return

        try:
            signature = ElGamalSignature.sign(msg, private_key)
            self.signature_result_text.delete(1.0, tk.END)
            self.signature_result_text.insert(1.0, json.dumps(signature, indent=4))
        except Exception as e:
            messagebox.showerror("Lỗi ký", str(e))

    def save_signature(self):
        sig_str = self.signature_result_text.get(1.0, tk.END).strip()
        if sig_str:
            try:
                self.save_to_file(json.loads(sig_str))
            except:
                pass

    # --- LOGIC TAB 3: KIỂM TRA ---
    def load_public_key_to_box(self):
        content = self.load_file_content()
        if content:
            self.verify_public_key_text.delete(1.0, tk.END)
            self.verify_public_key_text.insert(1.0, content)

    def load_signature_to_box(self):
        content = self.load_file_content()
        if content:
            self.verify_signature_input.delete(1.0, tk.END)
            self.verify_signature_input.insert(1.0, content)

    def load_file_to_verify(self):
        filename = filedialog.askopenfilename()
        if filename:
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    self.verify_message_text.delete(1.0, tk.END)
                    self.verify_message_text.insert(1.0, f.read())
            except:
                pass

    def verify_signature(self):
        # 1. Lấy khóa công khai
        pub_key_str = self.verify_public_key_text.get(1.0, tk.END).strip()
        if not pub_key_str:
            messagebox.showwarning("Thiếu", "Chưa có khóa công khai!")
            return
        try:
            public_key = json.loads(pub_key_str)
        except:
            messagebox.showerror("Lỗi", "Khóa công khai sai định dạng JSON!")
            return

        # 2. Lấy nội dung
        msg = self.verify_message_text.get(1.0, tk.END).strip()
        if not msg:
            messagebox.showwarning("Thiếu", "Chưa có nội dung văn bản!")
            return

        # 3. Lấy chữ ký
        sig_str = self.verify_signature_input.get(1.0, tk.END).strip()
        if not sig_str:
            messagebox.showwarning("Thiếu", "Chưa có chữ ký!")
            return
        try:
            signature = json.loads(sig_str)
        except:
            messagebox.showerror("Lỗi", "Chữ ký sai định dạng JSON!")
            return

        # 4. Kiểm tra
        try:
            valid = ElGamalSignature.verify(msg, signature, public_key)
            if valid:
                self.result_label.config(text="✓ CHỮ KÝ HỢP LỆ (Signature Valid)", fg="green")
                messagebox.showinfo("Kết quả", "Chữ ký HỢP LỆ!")
            else:
                self.result_label.config(text="✗ CHỮ KÝ KHÔNG HỢP LỆ (Invalid)", fg="red")
                messagebox.showwarning("Kết quả", "Chữ ký KHÔNG hợp lệ hoặc đã bị sửa đổi!")
        except Exception as e:
            messagebox.showerror("Lỗi thuật toán", str(e))

    def load_file_content(self):
        filename = filedialog.askopenfilename(filetypes=[("JSON files", "*.json"), ("All files", "*.*")])
        if filename:
            try:
                with open(filename, 'r') as f:
                    return f.read()
            except:
                messagebox.showerror("Lỗi", "Không đọc được file")
        return None


if __name__ == "__main__":
    root = tk.Tk()
    app = ElGamalGUI(root)
    root.mainloop()
