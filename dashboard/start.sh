#!/bin/bash

echo "🚀 Starting CyberHandsome EDR Dashboard..."
echo "📍 Current directory: $(pwd)"

# Check if node_modules exists
if [ ! -d "node_modules" ]; then
    echo "📦 Installing dependencies..."
    npm install
fi

# Check if backend is running
echo "🔍 Checking backend connection..."
if curl -f http://localhost:8080/api/public/health > /dev/null 2>&1; then
    echo "✅ Backend is running on port 8080"
else
    echo "⚠️  Backend is not running on port 8080"
    echo "💡 Please start the backend first: cd ../backend && go run main.go"
    echo "🔄 Starting dashboard anyway..."
fi

# Start the development server
echo "🌐 Starting React development server..."
npm run dev
