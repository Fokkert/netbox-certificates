from rest_framework import serializers


class ImportOptionsSerializer(serializers.Serializer):
    preview = serializers.BooleanField(default=False)
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, trim_whitespace=False)
    archive_password = serializers.CharField(required=False, allow_blank=True, write_only=True, trim_whitespace=False)
    import_chain = serializers.BooleanField(default=True)
    ca_only = serializers.BooleanField(default=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is None:
            return
        from ..preferences import get_preferences
        field = self.fields["import_chain"]
        field.default = field.default_empty_html = get_preferences().import_chain_default

    def validate(self, attrs):
        if set(self.initial_data) & {"owner", "groups", "description", "comments", "relationships", "plugin_version"}:
            raise serializers.ValidationError("Import accepts material only. Edit object properties separately.")
        return attrs


class ImportRequestSerializer(ImportOptionsSerializer):
    files = serializers.ListField(child=serializers.FileField(), allow_empty=False, write_only=True)
