import posthog from "posthog-js";

export function identifyUser(id: string, profile: { full_name: string; phone: string; email: string }) {
  posthog.identify(id, {
    name: profile.full_name,
    phone: profile.phone,
    email: profile.email,
  });
}

export function trackPage(path: string) {
  posthog.capture("$pageview", { path });
}
