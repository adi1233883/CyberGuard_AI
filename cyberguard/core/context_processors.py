"""Global context processor - injects site-wide branding info into every template."""


def branding(request):
    return {
        "SITE_NAME": "CyberGuard AI",
        "SITE_TAGLINE": "Intelligent Cybersecurity Framework for Threat Detection & Network Protection",
    }
