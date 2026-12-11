# WireLens – Network Traffic Analysis & Protocol Investigation Workbench

WireLens is a web-based cybersecurity learning and investigation platform designed to explore network traffic, inspect packets, analyze TCP streams, and identify suspicious network activities.

It provides an interactive environment inspired by Wireshark to help learners understand network protocols and basic network forensics.

## Features

- **Packet Inspector:** Examine packet details, headers, protocols, and packet bytes in Hex and ASCII.
- **TCP Follow Stream:** Inspect client-server communication and reconstruct TCP conversations.
- **Protocol Analytics:** Explore protocol distribution, network endpoints, and security findings.
- **Security Alerts:** Identify suspicious traffic patterns, cleartext authentication, and unusual DNS queries.
- **Guided Labs:** Practice network forensics through interactive investigation tasks.
- **Wireshark Filter Presets:** Apply commonly used display filters.
- **PCAP Support:** Upload and analyze packet capture files.
- **Sample Captures:** Explore simulated network traffic scenarios.

## Technology Stack

- React
- TypeScript
- Vite
- CSS
- Wireshark-inspired packet analysis concepts

## Project Structure

```text
WireLens/
├── src/
│   ├── components/
│   ├── data/
│   ├── engine/
│   ├── types/
│   ├── App.tsx
│   ├── main.tsx
│   └── index.css
├── .env.example
├── .gitignore
├── index.html
├── package.json
├── package-lock.json
├── README.md
├── tsconfig.json
└── vite.config.ts
```

## Installation and Setup

### Prerequisites

- Node.js
- npm
- Git

### 1. Clone the repository

```bash
git clone https://github.com/ayesha-maymuna33/WireLens.git
```

### 2. Navigate to the project

```bash
cd WireLens
```

### 3. Install dependencies

```bash
npm install
```

### 4. Configure environment variables

If your application requires Gemini API functionality, create a `.env.local` file and configure your API key using the variable expected by the application.

Never commit API keys or secrets to GitHub.

### 5. Start the development server

```bash
npm run dev
```

Open the local URL displayed in your terminal.

## Build for Production

```bash
npm run build
```

## Learning Objectives

This project explores:

- Network packet analysis
- TCP/IP communication
- HTTP and DNS protocols
- TCP stream investigation
- Network security monitoring
- Basic digital network forensics

## Disclaimer

WireLens is an educational project intended for cybersecurity learning and authorized network traffic analysis. Use it only with traffic and packet captures you are authorized to inspect.

## Author

**Ayesha Maymuna**

CSE Student | Aspiring Cybersecurity Professional

GitHub: https://github.com/ayesha-maymuna33

---

*Built as a hands-on learning project to explore network security and traffic analysis.*
