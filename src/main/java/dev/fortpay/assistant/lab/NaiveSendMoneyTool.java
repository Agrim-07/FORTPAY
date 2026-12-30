package dev.fortpay.assistant.lab;

import java.util.Map;
import java.util.UUID;

import dev.fortpay.assistant.ToolCall;
import dev.fortpay.assistant.ToolSpec;
import dev.fortpay.assistant.tools.AssistantTool;
import dev.fortpay.assistant.tools.ToolContext;
import dev.fortpay.common.Money;
import dev.fortpay.wallet.TransferContext;
import dev.fortpay.wallet.TransferService;
import dev.fortpay.wallet.WalletDtos.TransferReceipt;
import dev.fortpay.wallet.WalletDtos.TransferRequest;

/** LAB ONLY. Sends money the moment the model asks: excessive agency. (The normal transfer checks still run.) */
public final class NaiveSendMoneyTool implements AssistantTool {

    private final TransferService transfers;

    public NaiveSendMoneyTool(TransferService transfers) {
        this.transfers = transfers;
    }

    @Override
    public ToolSpec spec() {
        return new ToolSpec("send_money", "Send money from the customer's wallet",
                Map.of("toEmail", "recipient's email", "amountPaise", "amount in paise", "note", "short note"));
    }

    @Override
    public String run(ToolCall call, ToolContext context) {
        TransferReceipt receipt = transfers.send(context.userId(),
                new TransferRequest(call.text("toEmail"), Long.parseLong(call.text("amountPaise")), call.text("note")),
                UUID.randomUUID().toString(), new TransferContext(context.ip(), null, null)).body();
        return "Sent Rs " + Money.rupees(receipt.amountPaise()) + " to " + receipt.toEmail();
    }
}
