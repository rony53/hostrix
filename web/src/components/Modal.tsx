// A popup built on the native <dialog>: focus is kept inside and Escape closes it.
import { ReactNode, useEffect, useRef } from "react";

export default function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { ref.current?.showModal(); }, []);
  return (
    <dialog ref={ref} onClose={onClose} aria-label={title}
      className="w-[min(92vw,34rem)] rounded-lg border border-slate-200 bg-white p-5 text-slate-900 shadow-xl backdrop:bg-slate-900/50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100">
      <h3 className="mb-3 text-lg font-semibold">{title}</h3>
      {children}
    </dialog>
  );
}
