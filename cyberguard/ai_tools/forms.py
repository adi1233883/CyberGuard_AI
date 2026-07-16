from django import forms


class PhishingEmailForm(forms.Form):
    email_text = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={
            "class": "form-control", "rows": 12,
            "placeholder": "Paste the full email content here (headers + body)...",
        }),
        label="Email Content",
    )
    email_file = forms.FileField(
        required=False,
        widget=forms.ClearableFileInput(attrs={"class": "form-control", "accept": ".txt,.eml"}),
        label="Or upload a .txt / .eml file",
    )

    def clean(self):
        cleaned = super().clean()
        text = (cleaned.get("email_text") or "").strip()
        file = cleaned.get("email_file")

        if not text and not file:
            raise forms.ValidationError("Please paste an email or upload a .txt/.eml file.")

        if file:
            name = file.name.lower()
            if not (name.endswith(".txt") or name.endswith(".eml")):
                raise forms.ValidationError("Only .txt or .eml files are supported.")
            if file.size > 2 * 1024 * 1024:
                raise forms.ValidationError("File is too large (max 2 MB).")

        return cleaned
