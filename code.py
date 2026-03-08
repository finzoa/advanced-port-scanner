import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket
import threading
import queue
import subprocess
import platform
import re
import ssl
import csv
from urllib.parse import urlparse
from datetime import datetime

# ----------------------------
# CORE SCANNING ENGINE
# ----------------------------
class NmapEngine:
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 
        993, 995, 1433, 3306, 3389, 5432, 5900, 8000, 8080
    ]

    @staticmethod
    def resolve_target(target):
        """Resolves hostname to IP."""
        target = target.strip()
        if not target: raise ValueError("Target cannot be empty.")
        if "://" in target: target = urlparse(target).hostname
        
        try:
            ip = socket.gethostbyname(target)
            return target, ip
        except socket.gaierror:
            raise ValueError(f"Could not resolve hostname: {target}")

    @staticmethod
    def check_host_up(ip):
        """Checks if host is reachable via Ping."""
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', ip]
        try:
            response = subprocess.call(
                command, 
                stdout=subprocess.DEVNULL, 
                stderr=subprocess.DEVNULL,
                timeout=2.0
            )
            return response == 0
        except:
            return False

    @staticmethod
    def parse_ports(mode, custom_entry):
        if mode == "Top Ports":
            return NmapEngine.COMMON_PORTS
        elif "Range" in mode:
            try:
                parts = custom_entry.split('-')
                start, end = int(parts[0]), int(parts[1])
                if start < 1 or end > 65535 or start > end: raise ValueError
                return list(range(start, end + 1))
            except:
                raise ValueError("Invalid Range. Format: 1-1024")
        elif "Custom" in mode:
            try:
                return [int(p.strip()) for p in custom_entry.split(',')]
            except:
                raise ValueError("Invalid List. Format: 80, 443, 8080")
        return []

    @staticmethod
    def get_http_title(ip, port):
        """Feature 2: Smart HTTP Title Grabber"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            
            # Wrap socket for HTTPS
            if port == 443:
                s = context.wrap_socket(s, server_hostname=ip)
                
            s.connect((ip, port))
            request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Scanner/1.0\r\nConnection: close\r\n\r\n"
            s.send(request.encode())
            
            response = s.recv(4096).decode('utf-8', errors='ignore')
            s.close()
            
            # Extract Title using Regex
            title_match = re.search(r'<title>(.*?)</title>', response, re.IGNORECASE | re.DOTALL)
            if title_match:
                return f"WEB TITLE: {title_match.group(1).strip()}"
            return ""
        except:
            return ""

    @staticmethod
    def scan_single_target(ip, port, timeout=1.0):
        """Connects, grabs banner, and checks for Web Title."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            
            if result == 0:
                try:
                    service = socket.getservbyport(port)
                except:
                    service = "unknown"
                
                banner = ""
                
                # If web port, try to get Title first
                if port in [80, 8080, 443, 8000]:
                    banner = NmapEngine.get_http_title(ip, port)
                
                # If no web title, try generic banner grab
                if not banner:
                    try:
                        # Send a probe
                        s.send(b'HEAD / HTTP/1.0\r\n\r\n')
                        raw = s.recv(1024).decode('utf-8', errors='ignore').strip()
                        banner = raw.split('\n')[0][:60]
                    except: pass

                s.close()
                return (port, "OPEN", service, banner)
            
            s.close()
            return None
        except:
            return None

# ----------------------------
# GUI INTERFACE
# ----------------------------
class NmapScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Python Nmap-Style Scanner (v4.0)")
        self.geometry("950x750")
        self.configure(bg="#2b2b2b")

        self.stop_event = threading.Event()
        self.is_scanning = False
        self.scan_results = [] # Store for export

        self._setup_styles()
        self._build_layout()

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("Treeview", background="#333", foreground="white", fieldbackground="#333", rowheight=25)
        style.map("Treeview", background=[('selected', '#0078d7')])
        style.configure("Treeview.Heading", background="#444", foreground="white", font=('Arial', 10, 'bold'))
        style.configure("green.Horizontal.TProgressbar", background="#28a745")

    def _build_layout(self):
        # HEADER
        tk.Label(self, text="ADVANCED PORT SCANNER", font=("Segoe UI", 18, "bold"), bg="#1a1a1a", fg="#00ff00", pady=10).pack(fill="x")

        # INPUTS
        frame_top = tk.Frame(self, bg="#2b2b2b", pady=10)
        frame_top.pack(fill="x", padx=15)

        tk.Label(frame_top, text="Target IP/URL:", bg="#2b2b2b", fg="white").grid(row=0, column=0, sticky="w")
        self.ent_target = tk.Entry(frame_top, width=25, font=("Consolas", 11))
        self.ent_target.insert(0, "scanme.nmap.org")
        self.ent_target.grid(row=0, column=1, padx=10)

        tk.Label(frame_top, text="Profile:", bg="#2b2b2b", fg="white").grid(row=0, column=2, sticky="e")
        self.combo_mode = ttk.Combobox(frame_top, values=["Top Ports", "Range (e.g. 1-1024)", "Custom (e.g. 80,443)"], state="readonly", width=22)
        self.combo_mode.current(0)
        self.combo_mode.grid(row=0, column=3, padx=10)
        self.combo_mode.bind("<<ComboboxSelected>>", self._toggle_custom_input)

        self.ent_custom = tk.Entry(frame_top, width=15, bg="#444", fg="white")
        
        # BUTTONS
        btn_frame = tk.Frame(self, bg="#2b2b2b", pady=5)
        btn_frame.pack(fill="x", padx=15)
        
        self.btn_start = tk.Button(btn_frame, text="START SCAN", bg="#0078d7", fg="white", font=("Arial", 10, "bold"), width=15, command=self.start_thread)
        self.btn_start.pack(side="left")
        
        self.btn_stop = tk.Button(btn_frame, text="STOP", bg="#dc3545", fg="white", font=("Arial", 10, "bold"), width=10, command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=10)

        # Feature 1: Export Button
        self.btn_save = tk.Button(btn_frame, text="SAVE CSV", bg="#6c757d", fg="white", font=("Arial", 10, "bold"), width=12, command=self.save_results, state="disabled")
        self.btn_save.pack(side="right")

        # PROGRESS
        self.progress = ttk.Progressbar(self, style="green.Horizontal.TProgressbar", length=100, mode='determinate')
        self.progress.pack(fill="x", padx=15, pady=5)
        
        self.lbl_status = tk.Label(self, text="Ready.", bg="#2b2b2b", fg="#888", anchor="w")
        self.lbl_status.pack(fill="x", padx=15)

        # TABLE
        cols = ("Port", "State", "Service", "Version / Banner")
        self.tree = ttk.Treeview(self, columns=cols, show="headings")
        self.tree.heading("Port", text="PORT")
        self.tree.heading("State", text="STATE")
        self.tree.heading("Service", text="SERVICE")
        self.tree.heading("Version / Banner", text="VERSION / BANNER (Web Title)")

        self.tree.column("Port", width=80, anchor="center")
        self.tree.column("State", width=80, anchor="center")
        self.tree.column("Service", width=120, anchor="center")
        self.tree.column("Version / Banner", width=500, anchor="w")

        scroll = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        
        self.tree.pack(side="left", fill="both", expand=True, padx=(15,0), pady=10)
        scroll.pack(side="right", fill="y", padx=(0,15), pady=10)

    def _toggle_custom_input(self, event):
        mode = self.combo_mode.get()
        if "Top Ports" in mode:
            self.ent_custom.grid_forget()
        else:
            self.ent_custom.grid(row=0, column=4, padx=5)

    def stop_scan(self):
        if self.is_scanning:
            self.stop_event.set()
            self.lbl_status.config(text="Stopping...", fg="yellow")

    def save_results(self):
        """Feature 1: Save data to CSV."""
        if not self.scan_results: return
        
        f = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
        if not f: return

        try:
            with open(f, 'w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(["Target", "Port", "State", "Service", "Banner/Title", "Date"])
                for res in self.scan_results:
                    writer.writerow([self.target_host, res[0], res[1], res[2], res[3], datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
            messagebox.showinfo("Success", "Scan results saved successfully.")
        except Exception as e:
            messagebox.showerror("Error", f"Could not save file: {e}")

    def start_thread(self):
        target = self.ent_target.get()
        mode = self.combo_mode.get()
        custom = self.ent_custom.get()

        try:
            self.target_host, self.target_ip = NmapEngine.resolve_target(target)
            self.scan_ports = NmapEngine.parse_ports(mode, custom)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        for i in self.tree.get_children(): self.tree.delete(i)
        self.scan_results = []
        self.is_scanning = True
        self.stop_event.clear()
        
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.btn_save.config(state="disabled")
        self.progress['value'] = 0
        
        t = threading.Thread(target=self.run_logic, daemon=True)
        t.start()

    def run_logic(self):
        # 1. PING
        self.lbl_status.config(text=f"Pinging {self.target_ip}...", fg="white")
        is_up = NmapEngine.check_host_up(self.target_ip)

        if not is_up:
            self.after(0, lambda: self.lbl_status.config(text=f"Error: Host {self.target_ip} is Unreachable.", fg="#ff4444"))
            self.after(0, self.reset_ui)
            return

        # 2. SCAN
        total = len(self.scan_ports)
        self.lbl_status.config(text=f"Scanning {total} ports on {self.target_ip}...", fg="#00ff00")
        
        q = queue.Queue()
        for p in self.scan_ports: q.put(p)

        lock = threading.Lock()
        
        def worker():
            while not q.empty() and not self.stop_event.is_set():
                p = q.get()
                res = NmapEngine.scan_single_target(self.target_ip, p, timeout=1.0)
                if res:
                    with lock:
                        self.scan_results.append(res)
                        self.after(0, lambda r=res: self.tree.insert("", "end", values=r))
                
                done = total - q.qsize()
                perc = (done / total) * 100
                self.after(0, lambda v=perc: self.progress.configure(value=v))
                q.task_done()

        threads = []
        count = min(150, total)
        for _ in range(count):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            threads.append(t)

        for t in threads: t.join()

        self.is_scanning = False
        msg = "Scan Interrupted." if self.stop_event.is_set() else f"Done. Found {len(self.scan_results)} open ports."
        self.after(0, lambda: self.lbl_status.config(text=msg, fg="white"))
        self.after(0, self.reset_ui)

    def reset_ui(self):
        self.is_scanning = False
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.btn_save.config(state="normal" if self.scan_results else "disabled")

if __name__ == "__main__":
    app = NmapScannerGUI()
    app.mainloop()