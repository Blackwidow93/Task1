# PyCharm Setup Guide - Vulnerability Assessment Suite

This guide will help you set up and run the Vulnerability Assessment Suite in PyCharm.

## 📋 Prerequisites

- **PyCharm** (Community or Professional Edition)
- **Python 3.8 or higher** installed on your system
- **Git** (if cloning from repository)

---

## 🚀 Step-by-Step Setup in PyCharm

### Step 1: Open the Project in PyCharm

1. **Open PyCharm**
2. Click on **File → Open** (or **Open** on the welcome screen)
3. Navigate to the project directory: `/home/user/Task1`
4. Click **OK**

PyCharm will automatically detect it as a Python project.

---

### Step 2: Configure Python Interpreter

1. **Open Settings/Preferences:**
   - Windows/Linux: **File → Settings**
   - macOS: **PyCharm → Preferences**

2. **Navigate to Python Interpreter:**
   - Go to **Project: Task1 → Python Interpreter**

3. **Set up a Virtual Environment (Recommended):**
   - Click the **gear icon** ⚙️ → **Add**
   - Select **Virtualenv Environment**
   - Choose **New environment**
   - Location: `/home/user/Task1/venv`
   - Base interpreter: Select your Python 3.8+ installation
   - Check ☑️ **Inherit global site-packages** (optional)
   - Click **OK**

4. **Or use System Interpreter:**
   - Click the **gear icon** ⚙️ → **Add**
   - Select **System Interpreter**
   - Choose your Python 3.8+ installation
   - Click **OK**

---

### Step 3: Install Dependencies

#### Option A: Using PyCharm's UI (Easiest)

1. **Open** `requirements.txt` in PyCharm
2. You'll see a banner at the top saying **"Package requirements are not satisfied"**
3. Click **Install requirements**
4. Wait for installation to complete

#### Option B: Using PyCharm Terminal

1. **Open the Terminal** in PyCharm:
   - View → Tool Windows → Terminal
   - Or press **Alt+F12** (Windows/Linux) or **Option+F12** (macOS)

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Verify installation:**
   ```bash
   pip list
   ```

You should see all packages listed:
- requests==2.31.0
- beautifulsoup4==4.12.3
- urllib3==2.2.1
- sslyze==6.0.0
- cryptography==42.0.5
- lxml==5.1.0
- python-whois==0.8.0
- dnspython==2.6.1
- colorama==0.4.6
- tabulate==0.9.0
- validators==0.22.0

---

### Step 4: Configure Run Configuration

#### Method 1: Create Run Configuration via UI

1. **Open** `vulnerability_scanner.py` in the editor

2. **Right-click** in the editor → **More Run/Debug → Modify Run Configuration**

3. **Configure the settings:**
   - **Name:** `Vulnerability Scanner`
   - **Script path:** `/home/user/Task1/vulnerability_scanner.py`
   - **Parameters:** Add your command-line arguments here (see examples below)
   - **Python interpreter:** Should be auto-selected (your venv)
   - **Working directory:** `/home/user/Task1`

4. **Example Parameters:**
   ```
   https://ecom.bupa.com.sa/en/sme-landing --phone 7023389450 --output report.md
   ```

5. **Click** **OK**

#### Method 2: Create from Run Menu

1. **Click** **Run → Edit Configurations**
2. **Click** the **+** button → **Python**
3. Fill in the same details as above
4. **Click** **OK**

---

### Step 5: Run the Scanner

#### Option A: Using Run Configuration

1. **Select** your run configuration from the dropdown (top-right)
2. **Click** the **green play button** ▶️ or press **Shift+F10**
3. View output in the **Run** tool window at the bottom

#### Option B: Using Terminal

1. **Open Terminal** in PyCharm (Alt+F12)
2. **Run the scanner:**
   ```bash
   python vulnerability_scanner.py https://ecom.bupa.com.sa/en/sme-landing
   ```

#### Option C: Right-Click and Run

1. **Right-click** on `vulnerability_scanner.py` in the Project view
2. **Select** **Run 'vulnerability_scanner'**
3. PyCharm will run with default settings (you may need to add arguments)

---

## 📝 Common Run Examples

### Example 1: Basic Scan
```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa/en/sme-landing
```

**PyCharm Parameters:**
```
https://ecom.bupa.com.sa/en/sme-landing
```

### Example 2: Full Scan with Report
```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa/en/sme-landing --phone 7023389450 --output bupa_report.md
```

**PyCharm Parameters:**
```
https://ecom.bupa.com.sa/en/sme-landing --phone 7023389450 --output bupa_report.md
```

### Example 3: Multiple URLs
```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa/en/sme-landing https://ecom.bupa.com.sa/ar/sme-landing --output multi_scan.md
```

**PyCharm Parameters:**
```
https://ecom.bupa.com.sa/en/sme-landing https://ecom.bupa.com.sa/ar/sme-landing --output multi_scan.md
```

### Example 4: Custom Timeout
```bash
python vulnerability_scanner.py https://ecom.bupa.com.sa --timeout 20
```

**PyCharm Parameters:**
```
https://ecom.bupa.com.sa --timeout 20
```

---

## 🧪 Running Individual Modules

You can also run individual test modules independently:

### 1. Security Headers Analyzer
- **Right-click** `security_headers.py` → **Run 'security_headers'**

### 2. SSL/TLS Checker
- **Right-click** `ssl_tls_checker.py` → **Run 'ssl_tls_checker'**

### 3. OWASP Top 10 Tester
- **Right-click** `owasp_top10_tester.py` → **Run 'owasp_top10_tester'**

### 4. Input Validation Tester
- **Right-click** `input_validation_tester.py` → **Run 'input_validation_tester'**

### 5. Authentication Analyzer
- **Right-click** `auth_session_analyzer.py` → **Run 'auth_session_analyzer'**

---

## 🐛 Debugging in PyCharm

### Set Breakpoints

1. **Click** in the left gutter (next to line numbers) to set breakpoints
2. A red dot will appear
3. **Click** the **debug button** 🐞 (or press **Shift+F9**)
4. Program will pause at breakpoints
5. Use **Step Over (F8)**, **Step Into (F7)**, **Resume (F9)**

### View Variables

- When paused at a breakpoint, view the **Variables** tab in Debug window
- Hover over variables in code to see values
- Use **Evaluate Expression (Alt+F8)** for custom expressions

---

## 📊 Viewing Output Reports

After running the scanner:

1. **Generated reports** appear in the project root (`.md` files)
2. **Open in PyCharm:**
   - Double-click the report file
   - PyCharm will render the markdown with preview
3. **Toggle Preview:**
   - Click the **split view icon** in the top-right to see rendered markdown

---

## 🛠️ Troubleshooting

### Problem: "No Python interpreter configured"

**Solution:**
1. Go to **File → Settings → Project → Python Interpreter**
2. Click the gear icon → **Add**
3. Select or create a Python 3.8+ interpreter

### Problem: "Module not found" errors

**Solution:**
```bash
# In PyCharm Terminal
pip install -r requirements.txt --upgrade
```

### Problem: Permission errors on Linux/Mac

**Solution:**
```bash
# In PyCharm Terminal
chmod +x vulnerability_scanner.py
```

### Problem: SSL certificate errors

**Solution:**
- The scanner handles this automatically
- Check your network/proxy settings in PyCharm:
  - **File → Settings → Appearance & Behavior → System Settings → HTTP Proxy**

### Problem: Output not showing colors

**Solution:**
- PyCharm terminal supports colors by default
- If colors don't show, use `--no-color` flag:
  ```
  https://ecom.bupa.com.sa --no-color
  ```

---

## 💡 Pro Tips

### 1. Use Multiple Run Configurations
Create different run configurations for different scan types:
- **Quick Scan:** Single URL, short timeout
- **Full Scan:** Multiple URLs, full report
- **Debug Scan:** With breakpoints for development

### 2. Use TODO Comments
Add TODO comments in code:
```python
# TODO: Add rate limiting
```
View all TODOs: **View → Tool Windows → TODO**

### 3. Use Version Control
- PyCharm has built-in Git support
- View changes: **View → Tool Windows → Git** (Alt+9)
- Commit: **Ctrl+K** (Windows/Linux) or **Cmd+K** (macOS)

### 4. Enable Code Completion
PyCharm provides excellent autocomplete:
- **Ctrl+Space** for basic completion
- **Ctrl+Shift+Space** for smart completion

### 5. Quick Navigation
- **Ctrl+B** (or **Cmd+B**): Go to definition
- **Ctrl+Alt+Left/Right**: Navigate back/forward
- **Double-Shift**: Search everywhere

---

## 📖 Quick Reference

| Action | Shortcut (Windows/Linux) | Shortcut (macOS) |
|--------|-------------------------|------------------|
| Run | Shift+F10 | Ctrl+R |
| Debug | Shift+F9 | Ctrl+D |
| Terminal | Alt+F12 | Option+F12 |
| Settings | Ctrl+Alt+S | Cmd+, |
| Search Everywhere | Double-Shift | Double-Shift |
| Find in Files | Ctrl+Shift+F | Cmd+Shift+F |

---

## 🎯 Next Steps

1. ✅ Set up Python interpreter
2. ✅ Install dependencies
3. ✅ Create run configuration
4. ✅ Run your first scan
5. ✅ Review the generated report
6. ✅ Explore individual modules

---

## 📞 Need Help?

- Check the main **README.md** for detailed documentation
- Review **QUICKSTART.md** for quick examples
- Contact IT Security Team for support

---

**Happy Testing! 🔐**
