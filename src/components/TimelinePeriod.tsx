import { useRef, useState } from "react";
import { inPeriod, localDate, periodLabel, periods, type Period, type browse } from "../vaultBrowser";

export function TimelinePeriod({ period, rows, today, dateName, onChange }: {
  period: Period;
  rows: ReturnType<typeof browse>;
  today: Date;
  dateName: string;
  onChange: (next: Period) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [open, setOpen] = useState(false);
  function edit() {
    const current = typeof period === "string" ? null : period;
    setStart(current?.start ?? localDate(today));
    setEnd(current?.end ?? localDate(today));
    setOpen(true);
    dialog.current?.showModal();
  }
  const custom = typeof period !== "string";
  return <>
    <select aria-label={dateName + "范围"} className="input input-sm timeline-period"
      title="按本地日历筛选，近 7 天和近 30 天均含今天"
      value={custom ? "range" : period}
      onChange={e => {
        const key = e.currentTarget.value;
        if (key === "custom") edit();
        else if (key in periods) onChange(key as keyof typeof periods);
      }}>
      {Object.entries(periods).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      {custom && <option value="range">{periodLabel(period)}</option>}
      <option value="custom">{custom ? "更改日期…" : "自定义日期…"}</option>
    </select>
    <dialog ref={dialog} className="organize timeline-range" aria-labelledby="range-heading"
      onClose={() => setOpen(false)}>
      {open && <form onSubmit={event => {
        event.preventDefault();
        if (!start || !end || start > end) return;
        onChange({ start, end });
        dialog.current?.close();
      }}>
        <h2 id="range-heading">按{dateName}筛选</h2>
        <div className="organize-controls">
          <label>开始日期<input className="input" type="date" required value={start}
            min="0001-01-01" max="9999-12-31" onChange={e => setStart(e.target.value)} /></label>
          <label>结束日期<input className="input" type="date" required value={end}
            min="0001-01-01" max="9999-12-31" onChange={e => setEnd(e.target.value)} /></label>
        </div>
        {start && end && start > end ? <div role="alert">结束日期不能早于开始日期</div> :
          <span aria-live="polite">按本地日期，含首尾两天。{start && end && "匹配 " + inPeriod(rows, {start, end}, today).length + " 条"}</span>}
        <div className="organize-actions">
          <button type="button" className="btn" onClick={() => dialog.current?.close()}>取消</button>
          <button className="btn btn-primary" disabled={!start || !end || start > end}>应用日期</button>
        </div>
      </form>}
    </dialog>
  </>;
}
