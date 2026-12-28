import { useEffect, useRef, useState, type CSSProperties } from "react";

export interface TabOption<T extends string> {
  id: T;
  label: string;
}

export default function SlidingTabs<T extends string>({
  tabs,
  active,
  onChange,
  style,
}: {
  tabs: TabOption<T>[];
  active: T;
  onChange: (id: T) => void;
  style?: CSSProperties;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [indicator, setIndicator] = useState<{ left: number; width: number }>({
    left: 0,
    width: 0,
  });

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const activeBtn = container.querySelector<HTMLButtonElement>(
      `[data-tab-id="${active}"]`,
    );
    if (!activeBtn) return;
    setIndicator({
      left: activeBtn.offsetLeft,
      width: activeBtn.offsetWidth,
    });
  }, [active, tabs]);

  return (
    <div ref={containerRef} className="tab-group" style={style}>
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          data-tab-id={tab.id}
          className={`tab-btn${active === tab.id ? " active" : ""}`}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
        </button>
      ))}
      <span
        className="tab-indicator"
        style={{
          transform: `translateX(${indicator.left}px)`,
          width: indicator.width,
        }}
      />
    </div>
  );
}
