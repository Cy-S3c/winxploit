import { Routes, Route, Navigate } from 'react-router-dom'
import { lazy, Suspense } from 'react'
import Layout from './components/layout/Layout'
import Spinner from './components/ui/Spinner'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const Console = lazy(() => import('./pages/Console'))
const Sessions = lazy(() => import('./pages/Sessions'))
const Hosts = lazy(() => import('./pages/Hosts'))
const Modules = lazy(() => import('./pages/Modules'))
const Credentials = lazy(() => import('./pages/Credentials'))
const Loot = lazy(() => import('./pages/Loot'))
const AttackGraph = lazy(() => import('./pages/AttackGraph'))
const Opsec = lazy(() => import('./pages/Opsec'))
const Reports = lazy(() => import('./pages/Reports'))
const Settings = lazy(() => import('./pages/Settings'))

function PageLoader() {
  return (
    <div className="flex items-center justify-center h-full gap-3">
      <Spinner size="md" />
      <span className="text-neutral-400 text-sm font-mono">LOADING...</span>
    </div>
  )
}

export default function App() {
  return (
    <Layout>
      <Suspense fallback={<PageLoader />}>
        <Routes>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/console" element={<Console />} />
          <Route path="/sessions" element={<Sessions />} />
          <Route path="/hosts" element={<Hosts />} />
          <Route path="/modules" element={<Modules />} />
          <Route path="/credentials" element={<Credentials />} />
          <Route path="/loot" element={<Loot />} />
          <Route path="/attack-graph" element={<AttackGraph />} />
          <Route path="/opsec" element={<Opsec />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Suspense>
    </Layout>
  )
}
