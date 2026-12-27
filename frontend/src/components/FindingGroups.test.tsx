import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { makeFinding } from '../test/fixtures'
import { FindingGroups } from './FindingGroups'

describe('FindingGroups', () => {
  it('renders heuristic findings in a separate group from confirmed defects', () => {
    render(
      <FindingGroups
        emptyText="none"
        findings={[
          makeFinding({ id: 'c1', title: 'Real bug', classification: 'measurable_defect', validation_status: 'confirmed_bug' }),
          makeFinding({ id: 'h1', title: 'Maybe improve contrast', classification: 'heuristic_recommendation' }),
          makeFinding({ id: 'w1', title: 'Header missing', classification: 'potential_weakness', category: 'security' }),
        ]}
      />,
    )
    const confirmed = screen.getByTestId('group-confirmed')
    const heuristic = screen.getByTestId('group-heuristic')
    expect(within(confirmed).getByTestId('finding-c1')).toBeInTheDocument()
    expect(within(confirmed).queryByTestId('finding-h1')).toBeNull()
    expect(within(confirmed).queryByTestId('finding-w1')).toBeNull()
    expect(within(heuristic).getByTestId('finding-h1')).toBeInTheDocument()
    expect(within(heuristic).getByTestId('finding-w1')).toBeInTheDocument()
    expect(within(heuristic).getAllByTestId('classification-badge')[0]).toHaveTextContent('not a confirmed defect')
    expect(screen.getByTestId('finding-h1')).toHaveAttribute('data-group', 'heuristic')
  })

  it('shows an honest empty state', () => {
    render(<FindingGroups findings={[]} emptyText="Nothing reported." />)
    expect(screen.getByTestId('empty-state')).toHaveTextContent('Nothing reported.')
  })
})
