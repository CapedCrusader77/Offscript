import type { ReactNode } from "react"
import { percent } from "./types"

type Estimate = { value: number | null; low: number | null; high: number | null }

/** An average with its 95% range on a 0–100% track. The figures are always printed beside it. */
export function Range({ rate, children }: { rate: Estimate; children: ReactNode }) {
  const { value, low, high } = rate
  return (
    <div className="range">
      {value !== null && (
        <div className="track" aria-hidden="true">
          {low !== null && high !== null && (
            <span className="span" style={{ left: percent(low), width: percent(high - low) }} />
          )}
          <span className="dot" style={{ left: percent(value) }} />
        </div>
      )}
      <div>{children}</div>
    </div>
  )
}

export function Scale() {
  return (
    <span className="scale" aria-hidden="true">
      <span>0%</span>
      <span>50%</span>
      <span>100%</span>
    </span>
  )
}
