import { useEffect, useRef, useState, type CSSProperties, type ElementType, type ReactNode } from 'react'

/**
 * Fades and lifts its content in once, when it first scrolls into view.
 * Content is ALWAYS in the DOM and readable: where IntersectionObserver is missing (tests, old browsers) or the visitor asked for
 * reduced motion, it is shown at once, so the animation can never hide information.
 */
export function Reveal({ children, delay = 0, as, className = '', style }: { children: ReactNode; delay?: number; as?: ElementType; className?: string; style?: CSSProperties }) {
  const Tag = (as ?? 'div') as ElementType
  const ref = useRef<HTMLElement | null>(null)
  const supported = typeof IntersectionObserver !== 'undefined' && !(typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches)
  const [seen, setSeen] = useState(!supported)
  useEffect(() => {
    if (seen || !ref.current) return
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true)
          io.disconnect()
        }
      },
      { threshold: 0.12, rootMargin: '0px 0px -6% 0px' },
    )
    io.observe(ref.current)
    return () => io.disconnect()
  }, [seen])
  return (
    <Tag ref={ref} className={`reveal ${seen ? 'in' : ''} ${className}`.trim()} style={{ ...style, transitionDelay: seen && delay ? `${delay}ms` : undefined }}>
      {children}
    </Tag>
  )
}
