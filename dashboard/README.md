# EDR Dashboard

React dashboard for the Mini EDR system with real-time monitoring and security alert visualization.

## Features

- **Real-time Dashboard**: Auto-refreshes every 10 seconds
- **Device Management**: View connected endpoints and their status
- **Security Alerts**: Display and categorize security threats
- **Log Viewer**: Detailed process activity monitoring
- **Responsive Design**: Works on desktop and mobile devices
- **Modern UI**: Clean, professional interface with Tailwind CSS

## Components

### App.js
- Main application component with tab navigation
- Real-time data fetching from backend API
- Auto-refresh functionality
- Responsive layout

### DashboardStats.js
- Overview statistics cards
- Device counts and online status
- Alert summaries with severity indicators
- Recent activity metrics

### DeviceList.js
- Connected devices table
- Online/offline status indicators
- Device details (hostname, IP, OS)
- Last seen timestamps

### AlertPanel.js
- Security alerts display
- Severity-based color coding
- Process information for alerts
- Alert status management

### LogViewer.js
- Process activity logs
- Expandable log entries
- Process details (PID, CPU, memory, command line)
- Log type indicators

## Getting Started

### Prerequisites
- Node.js 14+
- npm or yarn
- Backend server running on localhost:8080

### Installation
```bash
cd dashboard
npm install
```

### Development
```bash
npm start
```

The dashboard will open at http://localhost:3000 and automatically proxy API requests to the backend.

### Production Build
```bash
npm run build
```

## Configuration

### Environment Variables
- `REACT_APP_API_URL`: Backend API URL (default: http://localhost:8080/api)

### Styling
- Uses Tailwind CSS for styling
- Custom animations and transitions
- Responsive design with mobile support
- Color-coded severity indicators

## API Integration

The dashboard connects to the following backend endpoints:

- `GET /api/devices` - Fetch connected devices
- `GET /api/alerts` - Fetch security alerts  
- `GET /api/logs` - Fetch system logs

## Features Breakdown

### Overview Tab
- System statistics dashboard
- Recent alerts summary
- Recent activity feed
- Key metrics at a glance

### Devices Tab
- All connected endpoints
- Real-time status updates
- Device information display
- Connection status indicators

### Alerts Tab
- Security threat detection
- Severity-based filtering
- Process context for alerts
- Alert status tracking

### Logs Tab
- Detailed process monitoring
- Expandable log entries
- Resource usage information
- Command line inspection

## UI/UX Features

- **Live Updates**: Auto-refresh every 10 seconds
- **Responsive Design**: Mobile-friendly layout
- **Color Coding**: Visual severity indicators
- **Smooth Animations**: Slide-in effects and transitions
- **Interactive Elements**: Expandable details and hover states
- **Professional Design**: Clean, modern interface

## Browser Support

- Chrome/Chromium 90+
- Firefox 88+
- Safari 14+
- Edge 90+
