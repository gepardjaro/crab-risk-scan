export function configure(frame, button, value) {
  frame.srcdoc = value;
  button.setAttribute("onclick", value);
}
