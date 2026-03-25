import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'
import report from './data/report.json'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App report={report} />
  </React.StrictMode>
)
