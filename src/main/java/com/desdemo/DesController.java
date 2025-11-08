package com.desdemo;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Arrays;

@Controller
public class DesController {

    // Default key to use for demonstration
    private static final String DEFAULT_KEY = "MySecretKey";

    /**
     * Handles the initial GET request for the encryption form.
     */
    @GetMapping("/")
    public String showForm(Model model) {
        model.addAttribute("key", DEFAULT_KEY);
        model.addAttribute("plaintext", "");
        model.addAttribute("ciphertext", "");
        model.addAttribute("decryptedText", "");
        model.addAttribute("error", null);
        return "des"; // refers to des.html template
    }

    /**
     * Handles the POST request to perform encryption and decryption.
     */
    @PostMapping("/process")
    public String processEncryption(
            @RequestParam("key") String key,
            @RequestParam("text") String text,
            Model model) {

        String plaintext = text;
        byte[] ciphertext = new byte[0];
        String stringifiedCiphertext = "";
        String decryptedText = "";
        String error = null;

        try {
            // 1. Initialize DES with the user-provided key
            DESEncryption des = new DESEncryption(key);

            // 2. Encrypt the text
            ciphertext = des.encryptText(plaintext);
            stringifiedCiphertext = Arrays.toString(ciphertext);

            // 3. Decrypt the ciphertext
            decryptedText = des.decryptText(ciphertext);

            // Check if decryption was successful
            if (!plaintext.equals(decryptedText)) {
                error = "Decryption Mismatch! Expected: '" + plaintext + "', Got: '" + decryptedText + "'";
                System.err.println(error);
            }

        } catch (Exception e) {
            error = "An error occurred during encryption/decryption: " + e.getMessage();
            e.printStackTrace();
        }

        // Add results back to the model for display
        model.addAttribute("key", key);
        model.addAttribute("plaintext", plaintext);
        model.addAttribute("ciphertext", stringifiedCiphertext);
        model.addAttribute("decryptedText", decryptedText);
        model.addAttribute("error", error);

        return "des"; // refers to des.html template
    }
}