import type { ReactNode } from 'react'

export function Card({
  title,
  actions,
  children,
  testId,
  className = '',
  headingLevel = 2,
}: {
  title?: ReactNode
  actions?: ReactNode
  children: ReactNode
  testId?: string
  className?: string
  headingLevel?: 2 | 3
}) {
  const H = headingLevel === 2 ? 'h2' : 'h3'
  return (
    <section className={`card ${className}`} data-testid={testId}>
      {(title || actions) && (
        <div className="card-header">
          {title && <H style={{ margin: 0 }}>{title}</H>}
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  )
}
