import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { expect, it } from "vitest";
import App from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { MEMBER, fakeClient, jsonResponse, type Handler } from "./helpers";

function start(handler: Handler) {
  const { client, fetchSpy } = fakeClient(handler);
  client.setToken("stored-session");
  render(
    <MemoryRouter initialEntries={["/projects"]}>
      <AuthProvider client={client}>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
  return { client, fetchSpy };
}

it("clears a rejected session and opens sign-in on 401", async () => {
  const { client } = start(() => jsonResponse({}, 401));
  expect(await screen.findByRole("heading", { name: "Sign in to CRAB" })).toBeInTheDocument();
  expect(client.getToken()).toBeNull();
});

it.each(["503", "network error"])("keeps the session after a %s and retries the original page", async (failure) => {
  let checks = 0;
  const { client, fetchSpy } = start((url) => {
    if (url.pathname === "/api/v1/auth/me") {
      if (++checks > 1) return jsonResponse(MEMBER);
      if (failure === "503") return jsonResponse({}, 503);
      throw new TypeError("offline");
    }
    return jsonResponse({ items: [], total: 0 });
  });
  const retry = await screen.findByRole("button", { name: "Retry" });
  expect(client.getToken()).toBe("stored-session");
  expect(fetchSpy).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("heading", { name: "Projects" })).not.toBeInTheDocument();

  await userEvent.click(retry);
  expect(await screen.findByRole("heading", { name: "Projects" })).toBeInTheDocument();
  expect(checks).toBe(2);
  expect(fetchSpy.mock.calls[1]?.[1]?.headers).toMatchObject({ Authorization: "Bearer stored-session" });
});

it("returns to sign-in if the server rejects the token on retry", async () => {
  let checks = 0;
  const { client } = start(() => jsonResponse({}, ++checks === 1 ? 503 : 401));
  await userEvent.click(await screen.findByRole("button", { name: "Retry" }));
  expect(await screen.findByRole("heading", { name: "Sign in to CRAB" })).toBeInTheDocument();
  expect(client.getToken()).toBeNull();
});

it("does not restore the login response's user after a 401 from the membership check", async () => {
  const { client } = start((url) =>
    url.pathname.endsWith("/auth/login")
      ? jsonResponse({ token: "new-session", user: MEMBER })
      : jsonResponse({ detail: "Session rejected" }, 401),
  );
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Username"), "dev");
  await user.type(screen.getByLabelText("Password"), "test-password");
  await user.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Session rejected");
  expect(client.getToken()).toBeNull();
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
});
