# 🔍 SQL Injection Scanner (Python)

A lightweight **SQL Injection Scanner** built in Python that detects vulnerable parameters in web applications by injecting a variety of SQL payloads.

This tool is designed for **educational purposes** and works well with deliberately vulnerable applications like DVWA and bWAPP.

---

## 🚀 Features

- ✅ Scan **GET parameters**
- ✅ Scan **HTML forms (POST & GET)**
- ✅ Supports **custom cookies (session handling)**
- ✅ Detects:
  - Error-based SQL Injection
  - Boolean-based SQL Injection
  - Time-based SQL Injection
- ✅ Payload-based testing engine
- ✅ Simple and extensible architecture

---

## 🛠️ Technologies Used

- Python 3
- requests
- BeautifulSoup (bs4)

---

## 📦 Installation

```bash
git clone https://github.com/your-username/sql-injection-scanner.git
cd sql-injection-scanner
pip install -r requirements.txt