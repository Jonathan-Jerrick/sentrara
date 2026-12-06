import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'

import { ErrorBoundary } from './components/ErrorBoundary'
import { RequireSession, Shell } from './components/Shell'
import { StepUp } from './components/StepUp'
import AcceptInvite from './pages/AcceptInvite'
import Account from './pages/Account'
import ApplicationSettings from './pages/ApplicationSettings'
import Applications from './pages/Applications'
import Audit from './pages/Audit'
import CallDetail from './pages/CallDetail'
import Calls from './pages/Calls'
import Connect from './pages/Connect'
import Landing from './pages/Landing'
import Ledger from './pages/Ledger'
import Login from './pages/Login'
import Members from './pages/Members'
import NewApplication from './pages/NewApplication'
import Overview from './pages/Overview'
import Policies from './pages/Policies'
import PolicyEditor from './pages/PolicyEditor'
import ResetPassword from './pages/ResetPassword'
import Review from './pages/Review'
import ReviewItem from './pages/ReviewItem'
import Sandbox from './pages/Sandbox'
import Customer from './pages/Customer'
import Customers from './pages/Customers'
import Signup from './pages/Signup'
import TwoFactor from './pages/TwoFactor'
import Privacy from './pages/Privacy'
import Activity from './pages/Activity'
import Alerts from './pages/Alerts'
import Detectors from './pages/Detectors'
import Help from './pages/Help'
import Setup from './pages/Setup'
import Usage from './pages/Usage'
import Reports from './pages/Reports'
import Webhooks from './pages/Webhooks'
import { SessionProvider, ToastProvider } from './state/store'

export default function App() {
  return (
    <ErrorBoundary>
      <SessionProvider>
        <ToastProvider>
          <StepUp />
          <BrowserRouter>
            <Routes>
              <Route path="/" element={<Landing />} />
              <Route path="/login" element={<Login />} />
              <Route path="/signup" element={<Signup />} />
              {/* The token travels in the fragment, which never reaches a server. */}
              <Route path="/invite" element={<AcceptInvite />} />
              <Route path="/reset" element={<ResetPassword />} />

              <Route element={<RequireSession />}>
                <Route path="/app/two-factor" element={<TwoFactor />} />

                <Route path="/app" element={<Shell />}>
                  <Route index element={<Applications />} />
                  <Route path="new" element={<NewApplication />} />
                  <Route path="members" element={<Members />} />
                  <Route path="audit" element={<Audit />} />
                  <Route path="ledger" element={<Ledger />} />
                  <Route path="policies" element={<Policies />} />
                  <Route path="policies/new" element={<PolicyEditor />} />
                  <Route path="policies/:id" element={<PolicyEditor />} />
                  <Route path="review" element={<Review />} />
                  <Route path="review/:id" element={<ReviewItem />} />
                  <Route path="privacy" element={<Privacy />} />
                  <Route path="alerts" element={<Alerts />} />
                  <Route path="overview" element={<Overview />} />
                  <Route path="activity" element={<Activity />} />
                  <Route path="usage" element={<Usage />} />
                  <Route path="detectors" element={<Detectors />} />
                  <Route path="setup" element={<Setup />} />
                  <Route path="help" element={<Help />} />
                  <Route path="webhooks" element={<Webhooks />} />
                  <Route path="reports" element={<Reports />} />
                  <Route path="account" element={<Account />} />

                  <Route path="a/:applicationId">
                    <Route index element={<Overview />} />
                    <Route path="calls" element={<Calls />} />
                    <Route path="calls/:id" element={<CallDetail />} />
                    <Route path="policies" element={<Policies />} />
                    <Route path="policies/new" element={<PolicyEditor />} />
                    <Route path="policies/:id" element={<PolicyEditor />} />
                    <Route path="sandbox" element={<Sandbox />} />
                    <Route path="customers" element={<Customers />} />
                    <Route path="customers/:id" element={<Customer />} />
                    <Route path="connect" element={<Connect />} />
                    <Route path="settings" element={<ApplicationSettings />} />
                  </Route>
                </Route>
              </Route>

              {/* A mistyped path goes home rather than showing a blank screen. */}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </ToastProvider>
      </SessionProvider>
    </ErrorBoundary>
  )
}
