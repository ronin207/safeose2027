from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [("agentkeys", "0001_initial")]
    operations = [
        migrations.CreateModel(
            name="EnrolmentCode",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("digest", models.CharField(max_length=64, unique=True)),
                ("identity", models.CharField(max_length=200)),
                ("purpose", models.CharField(max_length=16)),
                ("expires", models.FloatField()),
                ("used_at", models.FloatField(blank=True, null=True)),
            ],
        ),
        migrations.CreateModel(
            name="KeyEvent",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("kid", models.CharField(max_length=64)),
                ("identity", models.CharField(max_length=200)),
                ("reason", models.CharField(max_length=16)),
                ("at", models.FloatField()),
            ],
        ),
        migrations.CreateModel(
            name="UsedRequest",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("jti", models.CharField(max_length=120, unique=True)),
                ("until", models.FloatField()),
            ],
        ),
    ]
