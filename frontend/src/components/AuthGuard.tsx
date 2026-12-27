import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../lib/auth'
import { SkeletonBlock } from './Skeleton'

export function AuthGuard({ children }: { children?: React.ReactNode }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) {
    return (
      <div className="center-page" data-testid="auth-loading">
        <div className="narrow">
          <SkeletonBlock lines={4} />
        </div>
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  return <>{children ?? <Outlet />}</>
}
