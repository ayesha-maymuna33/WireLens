# 🔍 WireLens – Network Traffic Analysis & Protocol Investigation Workbench

<p align="center">
  <strong>Explore Network Traffic. Inspect Packets. Understand Protocols. Investigate Threats.</strong>
</p>

<p align="center">
  A web-based cybersecurity learning and network traffic investigation platform inspired by Wireshark.
</p>

<p align="center">
  <a href="https://wirelens-app.vercel.app">🌐 Live Demo</a> •
  <a href="https://github.com/ayesha-maymuna33/WireLens">💻 GitHub Repository:https://github.com/ayesha-maymuna33/WireLens</a>
</p>

---

## 📌 About the Project

**WireLens** is a web-based cybersecurity learning and investigation platform designed to help users explore network traffic, inspect packets, analyze TCP streams, and identify suspicious network activities.

Inspired by Wireshark, WireLens provides an interactive environment for understanding network communication and basic network forensics.

The platform allows users to upload PCAP files, examine packet information, follow TCP conversations, explore protocol statistics, and practice network investigation using guided labs.

Whether you are a networking student, cybersecurity enthusiast, or beginner exploring packet analysis, WireLens provides a practical environment to learn network traffic investigation.

## ✨ Key Features

### 1. 📦 Packet Inspector

- Inspect individual network packets.
- View packet numbers, timestamps, source and destination addresses.
- Examine protocols and packet lengths.
- Explore packet dissection details.
- View packet bytes in Hex and ASCII formats.
- Apply Wireshark-inspired display filters.

### 2. 🔄 TCP Follow Stream

- Follow TCP communication between client and server.
- Reconstruct conversations between endpoints.
- View client-to-server and server-to-client communication.
- Switch between ASCII and HEX representations.
- Investigate HTTP requests and responses.

### 3. 📊 Protocol Analytics

- View total captured packets.
- Analyze capture size and duration.
- Explore protocol distribution.
- Examine endpoint conversations.
- Review security findings and network anomalies.

### 4. 🚨 Security Alerts

- Identify suspicious network traffic patterns.
- Detect cleartext authentication indicators.
- Investigate unusual DNS queries.
- Explore potential network security issues.

### 5. 🧪 Guided Lab

- Learn Wireshark display filter expressions.
- Explore common network investigation scenarios.
- Practice filtering HTTP, DNS, TCP, ARP, and ICMP traffic.
- Understand packet analysis through practical examples.

### 6. 📁 PCAP File Support

- Upload PCAP capture files.
- Analyze uploaded network traffic.
- Explore sample capture scenarios.
- Export available capture data.

## 🖥️ Application Screenshots

The following screenshots showcase the main sections of WireLens.

### Packet Inspector

Inspect packets, protocols, headers, and packet bytes.

![Packet Inspector](screenshots/packet-inspector.png)

### TCP Follow Stream

Explore communication between client and server.

![TCP Follow Stream](screenshots/follow-stream.png)

### Protocol Analytics

Visualize protocol distribution and endpoint conversations.

![Protocol Analytics](screenshots/protocol-analytics.png)

### Guided Lab

Learn and practice Wireshark display filters.

![Guided Lab](screenshots/guided-lab.png)

## 🛠️ Technology Stack

| Technology                  | Purpose                           |
| --------------------------- | --------------------------------- |
| React                       | User interface development        |
| TypeScript                  | Type-safe development             |
| Vite                        | Development server and build tool |
| CSS                         | Styling and responsive interface  |
| Wireshark-inspired concepts | Network packet investigation      |

## 📂 Project Structure

```text
WireLens/
│
├── screenshots/
├── src/
│   ├── components/
│   ├── data/
│   ├── engine/
│   ├── types/
│   ├── App.tsx
│   ├── main.tsx
│   └── index.css
│
├── .env.example
├── .gitignore
├── index.html
├── metadata.json
├── package.json
├── package-lock.json
├── README.md
├── tsconfig.json
└── vite.config.ts
```

## ⚙️ Installation & Setup

Follow these steps to run WireLens locally.

### Prerequisites

Make sure you have installed:

- Node.js
- npm
- Git
- Visual Studio Code (recommended)

### Step 1: Clone the Repository

```bash
git clone https://github.com/ayesha-maymuna33/WireLens.git
```

### Step 2: Navigate to the Project Folder

```bash
cd WireLens
```

### Step 3: Install Dependencies

```bash
npm install
```

### Step 4: Configure Environment Variables

Check the `.env.example` file for the environment variables required by your project.

If API functionality is enabled, configure the required API key in your local environment file.

**Important:** Never upload API keys, passwords, or private credentials to GitHub.

### Step 5: Start the Development Server

```bash
npm run dev
```

Open the local URL displayed in your terminal.

## 🏗️ Build for Production

To create a production build, run:

```bash
npm run build
```

## 🎯 Learning Objectives

This project explores several important networking and cybersecurity concepts:

- Network packet analysis.
- TCP/IP communication.
- HTTP requests and responses.
- DNS queries and responses.
- TCP stream investigation.
- Network protocol identification.
- Network security monitoring.
- Basic digital network forensics.
- Wireshark display filters.

## 🔮 Future Improvements

Some possible future enhancements include:

- Advanced packet filtering and search.
- More detailed protocol dissection.
- Enhanced security analysis and alert reporting.
- Additional PCAP investigation scenarios.
- More interactive guided cybersecurity labs.
- Improved network traffic visualization.
- Advanced export and reporting options.

## 🔐 Security & Disclaimer

WireLens is an educational project intended for cybersecurity learning and authorized network traffic analysis.

Use the application only with packet captures and network traffic that you own or have permission to inspect.

Do not use this platform to access, intercept, or analyze unauthorized network communications.

## 👩‍💻 Author

**Ayesha Maymuna**

CSE Student | Aspiring Cybersecurity Professional

- GitHub: [@ayesha-maymuna33](https://github.com/ayesha-maymuna33)
- Project Repository: [WireLens](https://github.com/ayesha-maymuna33/WireLens)
- Live Demo: [wirelens-app.vercel.app](https://wirelens-app.vercel.app)

---

<p align="center">
  ⭐ If you find this project interesting, consider giving it a star!
</p>

<p align="center">
  <strong>Built with curiosity, creativity, and a passion for cybersecurity. 💙</strong>
</p>
