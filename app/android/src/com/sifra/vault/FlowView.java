package com.sifra.vault;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

final class FlowView {
    enum Theme {
        PHOSPHOR("Phosphor", 0xff090d0b, 0xff101713, 0xff79ee9c, 0xffdfe9e1, 0xffa0b5a7, 0xff090d0b),
        AMBER("Amber", 0xff0f0b08, 0xff17120d, 0xffffbf66, 0xffefe6d7, 0xffc1ac92, 0xff0f0b08),
        PAPER("Paper", 0xfff4f6f9, 0xffffffff, 0xff24446b, 0xff1c2633, 0xff435366, 0xffffffff);

        final String label;
        final int background, surface, accent, text, dim, onAccent;

        Theme(String label, int background, int surface, int accent, int text, int dim, int onAccent) {
            this.label = label;
            this.background = background;
            this.surface = surface;
            this.accent = accent;
            this.text = text;
            this.dim = dim;
            this.onAccent = onAccent;
        }
    }

    private final Activity activity;
    private final Theme theme;
    final int accent, text;

    FlowView(Activity activity) {
        this.activity = activity;
        theme = selectedTheme(activity);
        accent = theme.accent;
        text = theme.text;
        setBarColors(activity, theme);
    }

    static Theme selectedTheme(Activity activity) {
        if (activity.getSharedPreferences("appearance", Activity.MODE_PRIVATE).getBoolean("paperTheme", false)) {
            return Theme.PAPER;
        }
        return amberEnabled(activity) ? Theme.AMBER : Theme.PHOSPHOR;
    }

    static void applyAppearance(Activity activity, Theme theme) {
        String style = theme == Theme.PAPER ? "SifraPaperTheme" : "SifraTheme";
        activity.setTheme(activity.getResources().getIdentifier(style, "style", activity.getPackageName()));
        applyTypography(activity);
    }

    static void setBarColors(Activity activity, Theme theme) {
        activity.getWindow().setStatusBarColor(theme.background);
        activity.getWindow().setNavigationBarColor(theme.background);
        View decor = activity.getWindow().getDecorView();
        int flags = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        int previous = decor.getSystemUiVisibility();
        decor.setSystemUiVisibility(theme == Theme.PAPER ? previous | flags : previous & ~flags);
    }

    static boolean monoEnabled(android.content.Context context) {
        return context.getSharedPreferences("appearance", Activity.MODE_PRIVATE)
            .getBoolean("monoTypography", false);
    }

    static void setMonoEnabled(Activity activity, boolean mono) {
        activity.getSharedPreferences("appearance", Activity.MODE_PRIVATE)
            .edit().putBoolean("monoTypography", mono).apply();
        applyTypography(activity);
    }

    static void applyTypography(Activity activity) {
        String style = monoEnabled(activity) ? "SifraMonoTypography" : "SifraClassicTypography";
        int id = activity.getResources().getIdentifier(style, "style", activity.getPackageName());
        activity.getTheme().applyStyle(id, true);
    }

    static void present(Activity activity, View root) {
        if (android.os.Build.VERSION.SDK_INT >= 35 && activity.getApplicationInfo().targetSdkVersion >= 35) {
            int left = root.getPaddingLeft(), top = root.getPaddingTop();
            int right = root.getPaddingRight(), bottom = root.getPaddingBottom();
            root.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars()
                    | android.view.WindowInsets.Type.displayCutout());
                android.graphics.Insets keyboard = insets.getInsets(android.view.WindowInsets.Type.ime());
                view.setPadding(left + bars.left, top + bars.top, right + bars.right,
                    bottom + Math.max(bars.bottom, keyboard.bottom));
                return insets;
            });
        }
        activity.setContentView(root);
    }

    static Typeface typeface(android.content.Context context, boolean emphasis) {
        if (!monoEnabled(context)) return emphasis ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT;
        android.content.res.Resources resources = context.getResources();
        String name = emphasis ? "plex_semibold" : "plex_regular";
        return resources.getFont(resources.getIdentifier(name, "font", context.getPackageName()));
    }

    static boolean amberEnabled(Activity activity) {
        android.content.ComponentName alias = new android.content.ComponentName(activity,
            activity.getPackageName() + ".AmberLauncher");
        return activity.getPackageManager().getComponentEnabledSetting(alias)
            == android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
    }

    LinearLayout page(String title, Runnable back) {
        LinearLayout root = column();
        root.setBackgroundColor(theme.background);
        LinearLayout toolbar = new LinearLayout(activity);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setPadding(dp(back == null ? 16 : 4), 0, dp(16), 0);
        toolbar.setMinimumHeight(dp(60));
        root.addView(toolbar);
        if (back != null) {
            ImageButton up = new ImageButton(activity, null, android.R.attr.borderlessButtonStyle);
            up.setImageResource(activity.getResources().getIdentifier("nav_back", "drawable", activity.getPackageName()));
            up.setImageTintList(ColorStateList.valueOf(accent));
            up.setContentDescription("Back");
            up.setOnClickListener(v -> back.run());
            toolbar.addView(up, new LinearLayout.LayoutParams(dp(48), dp(48)));
        }
        TextView heading = new TextView(activity);
        heading.setText(title);
        heading.setTextSize(22);
        heading.setTextColor(text);
        heading.setTypeface(typeface(activity, true));
        heading.setAccessibilityHeading(true);
        toolbar.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        View divider = new View(activity);
        divider.setBackgroundColor(0x337f9286);
        root.addView(divider, new LinearLayout.LayoutParams(-1, dp(1)));
        return root;
    }

    LinearLayout content(LinearLayout root) {
        ScrollView scroll = new ScrollView(activity);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        LinearLayout body = column();
        body.setPadding(dp(16), dp(12), dp(16), dp(24));
        body.setFocusableInTouchMode(true);
        scroll.addView(body);
        present(activity, root);
        return body;
    }

    GradientDrawable surface(int color) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(12));
        return shape;
    }

    void style(Button button, boolean primary) {
        button.setAllCaps(false);
        button.setGravity(Gravity.CENTER);
        button.setMinHeight(dp(48));
        button.setMinimumWidth(0);
        button.setMinWidth(0);
        button.setTextColor(new ColorStateList(new int[][]{{-android.R.attr.state_enabled}, {}},
            new int[]{0xffa0a9a2, primary ? theme.onAccent : accent}));
        GradientDrawable fill = surface(primary ? accent : Color.TRANSPARENT);
        RippleDrawable touch = new RippleDrawable(ColorStateList.valueOf(0x3388968d), fill, surface(Color.WHITE));
        if (primary) {
            android.graphics.drawable.StateListDrawable states = new android.graphics.drawable.StateListDrawable();
            states.addState(new int[]{-android.R.attr.state_enabled}, surface(theme.surface));
            states.addState(new int[]{}, touch);
            button.setBackground(states);
        } else button.setBackground(touch);
    }

    void style(android.widget.EditText field) {
        field.setTextColor(text);
        field.setHintTextColor(theme == Theme.PAPER ? theme.dim : 0xff9aa79d);
        field.setPadding(dp(12), dp(10), dp(12), dp(10));
        field.setBackground(surface(theme.surface));
        field.setMinHeight(dp(48));
        LinearLayout.LayoutParams placement = new LinearLayout.LayoutParams(-1, -2);
        placement.bottomMargin = dp(8);
        field.setLayoutParams(placement);
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
