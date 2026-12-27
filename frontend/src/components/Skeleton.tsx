export function Skeleton({ height = 16, width = '100%' }: { height?: number; width?: number | string }) {
  return <span className="skeleton" style={{ height, width }} aria-hidden="true" />
}

export function SkeletonBlock({ lines = 3 }: { lines?: number }) {
  return (
    <div className="stack" role="status" aria-busy="true" aria-label="Loading" data-testid="skeleton">
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton key={i} height={18} width={i === lines - 1 ? '60%' : '100%'} />
      ))}
    </div>
  )
}
