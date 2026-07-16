from django import forms


class URLScanForm(forms.Form):
    url = forms.CharField(
        max_length=1000,
        widget=forms.TextInput(attrs={
            "class": "form-control form-control-lg",
            "placeholder": "https://example.com/path",
        }),
        label="Enter a URL to scan",
    )


class FileScanForm(forms.Form):
    file = forms.FileField(
        widget=forms.ClearableFileInput(attrs={"class": "form-control form-control-lg"}),
        label="Choose a file to scan",
    )
