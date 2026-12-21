package org.testfiles.hello;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i("test_files", "Hello from Android");
    }

    public static void main(String[] args) {
        System.out.println("Hello from DEX");
    }
}
