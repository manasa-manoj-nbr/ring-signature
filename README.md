# AnonRing: Ring Signatures Authentication System

## Prerequisites
Make sure you have Python and Node.js installed. In this project directory, run the following to install the necessary Python dependencies:
```bash
pip install ecdsa cryptography flask flask-cors
```

## How to Start the Application

You will need to open **two separate terminal windows** (one for the backend and one for the frontend).

### 1. Start the Python Backend
Open a new terminal window inside the `backend` folder and run the Flask API.
```bash
cd backend
python app.py
```
*(This will start the backend server on http://localhost:5000)*

### 2. Start the React Frontend
Open **another new terminal window** inside the `frontend` folder. First, install the node dependencies, then start the Vite development server.
```bash
cd frontend
npm install
npm run dev
```
*(This will start the frontend user interface. The terminal will give you a local URL. Open **http://localhost:5173** in your web browser!)*

## How to Run Automated Tests

To test the mathematical accuracy and integrity of the core cryptography code without starting the servers, you can run the test suite:
```bash
cd tests
python -m unittest test_ring_signature.py
```
*(This will execute 5 different test scenarios demonstrating that valid signatures pass and forged/modified signatures fail.)*
