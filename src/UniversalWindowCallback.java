package com.universal.inspector;

import android.app.Activity;
import android.content.Context;
import android.os.IBinder;
import android.text.InputType;
import android.util.ArrayMap;
import android.view.ActionMode;
import android.view.KeyEvent;
import android.view.KeyboardShortcutGroup;
import android.view.Menu;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.SearchEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.FrameLayout;

import java.lang.ref.WeakReference;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

public class UniversalWindowCallback implements Window.Callback {
    private final Window.Callback orig;

    private static WeakReference<Activity> sActivityRef = new WeakReference<>(null);
    private static WeakReference<View> sDecorViewRef = new WeakReference<>(null);
    private static WeakReference<UniversalInputView> sInputViewRef = new WeakReference<>(null);
    private static volatile int sDecorWidth = 0;
    private static volatile int sDecorHeight = 0;

    public UniversalWindowCallback(Window.Callback original) {
        this.orig = original;
    }

    private static native boolean nativeOnTouch(int actionMasked, float x, float y, int decorW, int decorH);
    private static native boolean nativeOnKey(int action, int keyCode, int unicodeChar);
    private static native void nativeOnText(String text);
    private static native void nativeOnBackspace(int count);

    // View transparan 1x1 px untuk menerima InputConnection (commitText / backspace) dari Gboard
    private static class UniversalInputView extends View {
        public UniversalInputView(Context context) {
            super(context);
            setFocusable(true);
            setFocusableInTouchMode(true);
            setAlpha(0.0f);
            setBackgroundColor(0x00000000);
        }

        @Override
        public boolean onCheckIsTextEditor() {
            return true;
        }

        @Override
        public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
            outAttrs.inputType = InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
            outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI
                    | EditorInfo.IME_FLAG_NO_FULLSCREEN
                    | EditorInfo.IME_ACTION_DONE;

            return new BaseInputConnection(this, false) {
                @Override
                public boolean commitText(CharSequence text, int newCursorPosition) {
                    if (text != null && text.length() > 0) {
                        nativeOnText(text.toString());
                    }
                    return true;
                }

                @Override
                public boolean setComposingText(CharSequence text, int newCursorPosition) {
                    if (text != null && text.length() > 0) {
                        nativeOnText(text.toString());
                    }
                    return true;
                }

                @Override
                public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                    if (beforeLength > 0) {
                        nativeOnBackspace(beforeLength);
                        return true;
                    }
                    return super.deleteSurroundingText(beforeLength, afterLength);
                }

                @Override
                public boolean sendKeyEvent(KeyEvent event) {
                    if (event != null && event.getAction() == KeyEvent.ACTION_DOWN) {
                        int code = event.getKeyCode();
                        if (code == KeyEvent.KEYCODE_DEL) {
                            nativeOnBackspace(1);
                            return true;
                        } else if (code == KeyEvent.KEYCODE_ENTER || code == KeyEvent.KEYCODE_NUMPAD_ENTER) {
                            nativeOnKey(KeyEvent.ACTION_DOWN, code, 0);
                            return true;
                        } else {
                            int uni = event.getUnicodeChar();
                            if (uni > 0) {
                                nativeOnText(String.valueOf((char) uni));
                                return true;
                            }
                        }
                    }
                    return super.sendKeyEvent(event);
                }

                @Override
                public boolean performEditorAction(int actionCode) {
                    nativeOnKey(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER, 0);
                    toggleKeyboard(false);
                    return true;
                }
            };
        }

        @Override
        public boolean onKeyPreIme(int keyCode, KeyEvent event) {
            if (event != null && event.getAction() == KeyEvent.ACTION_DOWN) {
                if (keyCode == KeyEvent.KEYCODE_DEL) {
                    nativeOnBackspace(1);
                    return true;
                }
            }
            return super.onKeyPreIme(keyCode, event);
        }

        @Override
        public boolean dispatchTouchEvent(MotionEvent event) {
            // Jangan pernah mencuri sentuhan layar dari game atau ImGui
            return false;
        }
    }

    public static void attach() {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method curAtMethod = atClass.getDeclaredMethod("currentActivityThread");
            curAtMethod.setAccessible(true);
            Object atObj = curAtMethod.invoke(null);
            if (atObj == null) return;

            Field mActivitiesField = atClass.getDeclaredField("mActivities");
            mActivitiesField.setAccessible(true);
            Object activitiesObj = mActivitiesField.get(atObj);
            if (!(activitiesObj instanceof ArrayMap)) return;

            ArrayMap<?, ?> activities = (ArrayMap<?, ?>) activitiesObj;
            Activity targetActivity = null;

            for (Object record : activities.values()) {
                if (record == null) continue;
                Class<?> recClass = record.getClass();
                Field pausedField = recClass.getDeclaredField("paused");
                pausedField.setAccessible(true);
                boolean paused = pausedField.getBoolean(record);

                Field actField = recClass.getDeclaredField("activity");
                actField.setAccessible(true);
                Activity act = (Activity) actField.get(record);

                if (act != null) {
                    if (!paused) {
                        targetActivity = act;
                        break;
                    }
                    if (targetActivity == null) {
                        targetActivity = act;
                    }
                }
            }

            if (targetActivity == null) return;
            sActivityRef = new WeakReference<>(targetActivity);

            Window window = targetActivity.getWindow();
            if (window == null) return;

            View decor = window.getDecorView();
            if (decor != null) {
                sDecorViewRef = new WeakReference<>(decor);
                int w = decor.getWidth();
                int h = decor.getHeight();
                if (w > 0) sDecorWidth = w;
                if (h > 0) sDecorHeight = h;
            }

            Window.Callback currentCb = window.getCallback();
            if (currentCb != null && !(currentCb instanceof UniversalWindowCallback)) {
                window.setCallback(new UniversalWindowCallback(currentCb));
            }
        } catch (Throwable ignored) {
        }
    }

    public static void toggleKeyboard(final boolean show) {
        try {
            final Activity act = sActivityRef.get();
            final View decor = sDecorViewRef.get();
            if (act == null || decor == null) return;

            act.runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        InputMethodManager imm = (InputMethodManager) act.getSystemService(Context.INPUT_METHOD_SERVICE);
                        if (imm == null) return;

                        UniversalInputView inputView = sInputViewRef.get();
                        if (inputView == null && decor instanceof ViewGroup) {
                            inputView = new UniversalInputView(act);
                            FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(1, 1);
                            ((ViewGroup) decor).addView(inputView, lp);
                            sInputViewRef = new WeakReference<>(inputView);
                        }

                        View targetView = (inputView != null) ? inputView : decor;

                        if (show) {
                            targetView.setVisibility(View.VISIBLE);
                            targetView.setFocusable(true);
                            targetView.setFocusableInTouchMode(true);
                            targetView.requestFocus();
                            imm.restartInput(targetView);
                            boolean shown = imm.showSoftInput(targetView, InputMethodManager.SHOW_FORCED);
                            if (!shown) {
                                imm.toggleSoftInput(InputMethodManager.SHOW_FORCED, 0);
                            }
                        } else {
                            IBinder token = targetView.getWindowToken();
                            if (token != null) {
                                imm.hideSoftInputFromWindow(token, 0);
                            }
                            targetView.clearFocus();
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        try {
            if (event != null) {
                int actionMasked = event.getActionMasked();
                int actionIndex = event.getActionIndex();
                float x = event.getX(actionIndex);
                float y = event.getY(actionIndex);
                if (nativeOnTouch(actionMasked, x, y, sDecorWidth, sDecorHeight)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return orig != null && orig.dispatchTouchEvent(event);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        try {
            if (event != null) {
                int action = event.getAction();
                int keyCode = event.getKeyCode();
                int uniChar = event.getUnicodeChar();
                if (nativeOnKey(action, keyCode, uniChar)) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return orig != null && orig.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchKeyShortcutEvent(KeyEvent event) {
        return orig != null && orig.dispatchKeyShortcutEvent(event);
    }

    @Override
    public boolean dispatchTrackballEvent(MotionEvent event) {
        return orig != null && orig.dispatchTrackballEvent(event);
    }

    @Override
    public boolean dispatchGenericMotionEvent(MotionEvent event) {
        return orig != null && orig.dispatchGenericMotionEvent(event);
    }

    @Override
    public boolean dispatchPopulateAccessibilityEvent(AccessibilityEvent event) {
        return orig != null && orig.dispatchPopulateAccessibilityEvent(event);
    }

    @Override
    public View onCreatePanelView(int featureId) {
        return orig != null ? orig.onCreatePanelView(featureId) : null;
    }

    @Override
    public boolean onCreatePanelMenu(int featureId, Menu menu) {
        return orig != null && orig.onCreatePanelMenu(featureId, menu);
    }

    @Override
    public boolean onPreparePanel(int featureId, View view, Menu menu) {
        return orig != null && orig.onPreparePanel(featureId, view, menu);
    }

    @Override
    public boolean onMenuOpened(int featureId, Menu menu) {
        return orig != null && orig.onMenuOpened(featureId, menu);
    }

    @Override
    public boolean onMenuItemSelected(int featureId, MenuItem item) {
        return orig != null && orig.onMenuItemSelected(featureId, item);
    }

    @Override
    public void onWindowAttributesChanged(WindowManager.LayoutParams attrs) {
        if (orig != null) orig.onWindowAttributesChanged(attrs);
    }

    @Override
    public void onContentChanged() {
        if (orig != null) orig.onContentChanged();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        if (orig != null) orig.onWindowFocusChanged(hasFocus);
    }

    @Override
    public void onAttachedToWindow() {
        if (orig != null) orig.onAttachedToWindow();
    }

    @Override
    public void onDetachedFromWindow() {
        if (orig != null) orig.onDetachedFromWindow();
    }

    @Override
    public void onPanelClosed(int featureId, Menu menu) {
        if (orig != null) orig.onPanelClosed(featureId, menu);
    }

    @Override
    public boolean onSearchRequested() {
        return orig != null && orig.onSearchRequested();
    }

    @Override
    public boolean onSearchRequested(SearchEvent searchEvent) {
        return orig != null && orig.onSearchRequested(searchEvent);
    }

    @Override
    public ActionMode onWindowStartingActionMode(ActionMode.Callback callback) {
        return orig != null ? orig.onWindowStartingActionMode(callback) : null;
    }

    @Override
    public ActionMode onWindowStartingActionMode(ActionMode.Callback callback, int type) {
        return orig != null ? orig.onWindowStartingActionMode(callback, type) : null;
    }

    @Override
    public void onActionModeStarted(ActionMode mode) {
        if (orig != null) orig.onActionModeStarted(mode);
    }

    @Override
    public void onActionModeFinished(ActionMode mode) {
        if (orig != null) orig.onActionModeFinished(mode);
    }

    @Override
    public void onProvideKeyboardShortcuts(List<KeyboardShortcutGroup> data, Menu menu, int deviceId) {
        if (orig != null) orig.onProvideKeyboardShortcuts(data, menu, deviceId);
    }

    @Override
    public void onPointerCaptureChanged(boolean hasCapture) {
        if (orig != null) orig.onPointerCaptureChanged(hasCapture);
    }
}
