export function configure(frame, button, value, listener) {
  frame.setAttribute("title", value);
  button.addEventListener("click", listener);
}
