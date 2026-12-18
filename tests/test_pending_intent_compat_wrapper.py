"""AND-CONF-009: a FLAG_IMMUTABLE compat wrapper is not itself a missing flag."""
import os

from narvy.rule_engine import load_rules_from_dir, run_rules_on_file

RULES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "narvy", "rules", "android",
)

WRAPPER_SRC = """package eu.example;
public class PendingIntentCompat {
    public static PendingIntent getActivity(Context context, int requestCode, Intent intent, int flags) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || (flags & PendingIntent.FLAG_MUTABLE) != 0)
            return PendingIntent.getActivity(context, requestCode, intent, flags);
        else
            return PendingIntent.getActivity(context, requestCode, intent, flags | PendingIntent.FLAG_IMMUTABLE);
    }
}
"""

WRAPPER_DECOMPILED = """package eu.example;
public class PendingIntentCompat {
    public static PendingIntent getService(Context context, int i, Intent intent, int i2) {
        if (Build.VERSION.SDK_INT < 31 || (i2 & 33554432) != 0) {
            return PendingIntent.getService(context, i, intent, i2);
        }
        return PendingIntent.getService(context, i, intent, i2 | 67108864);
    }
}
"""

UNGUARDED = """package eu.example;
public class Notifier {
    void show(Context context, Intent intent, int flags) {
        PendingIntent pi = PendingIntent.getActivity(context, 0, intent, flags);
        PendingIntent pj = PendingIntent.getActivity(context, 0, intent, 134217728);
    }
}
"""


def _run(tmp_path, src):
    p = tmp_path / "PendingIntentCompat.java"
    p.write_text(src)
    rules = [r for r in load_rules_from_dir(RULES_DIR) if r["id"] == "AND-CONF-009"]
    assert rules
    return run_rules_on_file(str(p), rules)


def test_source_compat_wrapper_is_not_reported(tmp_path):
    assert _run(tmp_path, WRAPPER_SRC) == []


def test_decompiled_compat_wrapper_is_not_reported(tmp_path):
    assert _run(tmp_path, WRAPPER_DECOMPILED) == []


def test_unguarded_variable_and_mutable_literal_are_still_reported(tmp_path):
    assert len(_run(tmp_path, UNGUARDED)) == 2


WRAPPER_JADX_INVERTED = """public class PendingIntentCompat {
    public static PendingIntent getActivity(Context context, int i2, Intent intent, int i3) {
        if (Build.VERSION.SDK_INT >= 31 && (33554432 & i3) == 0) {
            return PendingIntent.getActivity(context, i2, intent, i3 | 67108864);
        }
        return PendingIntent.getActivity(context, i2, intent, i3);
    }
}
"""

GUARD_WITHOUT_IMMUTABLE_PATH = """public class X {
    PendingIntent a(Context c, Intent intent, int flags) {
        if (Build.VERSION.SDK_INT < 31 || (flags & PendingIntent.FLAG_MUTABLE) != 0)
            return PendingIntent.getActivity(c, 0, intent, flags);
        return PendingIntent.getActivity(c, 0, intent, flags);
    }
}
"""


def test_inverted_decompiled_wrapper_is_not_reported(tmp_path):
    assert _run(tmp_path, WRAPPER_JADX_INVERTED) == []


def test_guard_without_an_immutable_path_is_still_reported(tmp_path):
    assert len(_run(tmp_path, GUARD_WITHOUT_IMMUTABLE_PATH)) == 2
