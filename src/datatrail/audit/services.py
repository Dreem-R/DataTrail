"""Companies an app hands data to, recognised by npm package, browser global or host.

Each entry is (company, what it is for). Anything not listed still shows up in a
report under its host name.
"""

SERVICES: dict[str, tuple[str, str]] = {
    "posthog-js": ("PostHog", "analytics"),
    "posthog-node": ("PostHog", "analytics"),
    "mixpanel-browser": ("Mixpanel", "analytics"),
    "mixpanel": ("Mixpanel", "analytics"),
    "@amplitude/analytics-browser": ("Amplitude", "analytics"),
    "amplitude-js": ("Amplitude", "analytics"),
    "@segment/analytics-next": ("Segment", "analytics"),
    "firebase/analytics": ("Google Analytics", "analytics"),
    "react-ga4": ("Google Analytics", "analytics"),
    "react-ga": ("Google Analytics", "analytics"),
    "@vercel/analytics": ("Vercel Analytics", "analytics"),
    "logrocket": ("LogRocket", "analytics"),
    "@sentry/react": ("Sentry", "error tracking"),
    "@sentry/nextjs": ("Sentry", "error tracking"),
    "@sentry/browser": ("Sentry", "error tracking"),
    "@sentry/node": ("Sentry", "error tracking"),
    "openai": ("OpenAI", "AI model"),
    "@anthropic-ai/sdk": ("Anthropic", "AI model"),
    "@google/generative-ai": ("Google Gemini", "AI model"),
    "@google/genai": ("Google Gemini", "AI model"),
    "groq-sdk": ("Groq", "AI model"),
    "@mistralai/mistralai": ("Mistral", "AI model"),
    "cohere-ai": ("Cohere", "AI model"),
    "replicate": ("Replicate", "AI model"),
    "ai": ("AI provider", "AI model"),
    "resend": ("Resend", "email"),
    "@sendgrid/mail": ("SendGrid", "email"),
    "nodemailer": ("Email server", "email"),
    "@emailjs/browser": ("EmailJS", "email"),
    "emailjs-com": ("EmailJS", "email"),
    "twilio": ("Twilio", "SMS"),
    "stripe": ("Stripe", "payments"),
    "razorpay": ("Razorpay", "payments"),
}

GLOBAL_SERVICES: dict[str, tuple[str, str]] = {
    "gtag": ("Google Analytics", "analytics"),
    "fbq": ("Meta Pixel", "advertising"),
    "ttq": ("TikTok Pixel", "advertising"),
    "posthog": ("PostHog", "analytics"),
    "mixpanel": ("Mixpanel", "analytics"),
    "dataLayer": ("Google Tag Manager", "analytics"),
    "clarity": ("Microsoft Clarity", "analytics"),
    "emailjs": ("EmailJS", "email"),
}

HOSTS: dict[str, tuple[str, str]] = {
    "openai.com": ("OpenAI", "AI model"),
    "anthropic.com": ("Anthropic", "AI model"),
    "generativelanguage.googleapis.com": ("Google Gemini", "AI model"),
    "groq.com": ("Groq", "AI model"),
    "ai.gateway.lovable.dev": ("Lovable AI", "AI model"),
    "openrouter.ai": ("OpenRouter", "AI model"),
    "resend.com": ("Resend", "email"),
    "sendgrid.com": ("SendGrid", "email"),
    "twilio.com": ("Twilio", "SMS"),
    "msg91.com": ("MSG91", "SMS"),
    "graph.facebook.com": ("Meta WhatsApp", "messaging"),
    "api.telegram.org": ("Telegram", "messaging"),
    "hooks.slack.com": ("Slack", "messaging"),
    "discord.com": ("Discord", "messaging"),
    "razorpay.com": ("Razorpay", "payments"),
    "stripe.com": ("Stripe", "payments"),
}
