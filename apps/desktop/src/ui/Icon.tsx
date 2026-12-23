import "./icon.css";

/**
 * Line icons drawn on a 16-unit grid. The geometry is the icon itself. Its stroke
 * weight and size come from tokens through icon.css.
 */
const paths = {
  chevronRight: "M6 3.5 10.5 8 6 12.5",
  chevronDown: "M3.5 6 8 10.5 12.5 6",
  chevronUp: "M3.5 10 8 5.5 12.5 10",
  arrowLeft: "M13 8H3.5M7.5 4 3.5 8l4 4",
  folderOpen: "M1.5 4.5v8h11l2-5.5H4L2.5 12.5M1.5 4.5V3h4l1.5 1.5h6V7",
  compare: "M2 5h10M9 2l3 3-3 3M14 11H4M7 8l-3 3 3 3",
  info: "M8 14.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13ZM8 7.25V11M8 4.75v.5",
  save: "M8 2v8M4.5 6.5 8 10l3.5-3.5M2.5 11v2.5h11V11",
  expand: "M4 6.5 8 10.5 12 6.5M4 2.5 8 6.5 12 2.5",
  collapse: "M4 9.5 8 5.5 12 9.5M4 13.5 8 9.5 12 13.5",
  check: "M3.5 8.5 6.5 11.5 12.5 4.5",
  alert: "M8 1.75 15 14.25H1L8 1.75ZM8 6.5v3.5M8 12v.25",
  stop: "M8 14.5a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13ZM5.5 5.5l5 5M10.5 5.5l-5 5",
  file: "M3.5 1.5h6l3 3v10h-9ZM9.5 1.5v3h3",
  plus: "M8 3v10M3 8h10",
  close: "M4 4l8 8M12 4l-8 8",
  copy: "M5.5 5.5h8v8h-8ZM10.5 5.5v-3h-8v8h3",
  search: "M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10ZM10.5 10.5 14 14",
  code: "M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5",
  heart: "M8 13.5S2 10 2 6.25A3 3 0 0 1 8 5a3 3 0 0 1 6 1.25C14 10 8 13.5 8 13.5Z",
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name }: Readonly<{ name: IconName }>) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
      <path d={paths[name]} />
    </svg>
  );
}
