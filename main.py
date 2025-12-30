import hashlib
import time
from ecdsa import SigningKey, VerifyingKey, SECP256k1


class Hash:
    @staticmethod
    def toSHA1(message):
        return hashlib.sha256(message.encode('utf-8')).hexdigest()


class KeyPair:
    def __init__(self):
        self.private_key = SigningKey.generate(curve=SECP256k1)
        self.public_key = self.private_key.verifying_key

    def get_private_hex(self):
        return self.private_key.to_string().hex()

    def get_public_hex(self):
        return self.public_key.to_string().hex()


class Signature:
    @staticmethod
    def sign_data(private_key, message):
        return private_key.sign(message.encode('utf-8')).hex()

    @staticmethod
    def verify_signature(public_key_hex, signature_hex, message):
        try:
            public_key = VerifyingKey.from_string(bytes.fromhex(public_key_hex), curve=SECP256k1)
            return public_key.verify(bytes.fromhex(signature_hex), message.encode('utf-8'))
        except:
            return False


class Account:
    def __init__(self, account_id):
        self.accountID = account_id
        self.wallet = []
        self.balance = 0

    def add_key_pair_to_wallet(self, key_pair):
        self.wallet.append(key_pair)

    def update_balance(self, amount):
        self.balance += amount

    def get_balance(self):
        return self.balance

    def create_payment_op(self, receiver, amount, key_index=0):
        if key_index >= len(self.wallet):
            raise Exception("No key at this index")

        sender_key_pair = self.wallet[key_index]
        message = f"{self.accountID}{receiver.accountID}{amount}"
        signature = Signature.sign_data(sender_key_pair.private_key, message)

        return Operation(self, receiver, amount, signature, sender_key_pair.get_public_hex())


class Operation:
    def __init__(self, sender, receiver, amount, signature, public_key):
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.signature = signature
        self.public_key = public_key

    def to_string(self):
        return f"{self.sender.accountID}->{self.receiver.accountID}:{self.amount}"

    @staticmethod
    def verify_operation(operation):
        message = f"{operation.sender.accountID}{operation.receiver.accountID}{operation.amount}"
        return Signature.verify_signature(operation.public_key, operation.signature, message)


class Transaction:
    def __init__(self, operations, nonce):
        self.set_of_operations = operations
        self.nonce = nonce
        self.transactionID = self.calculate_hash()

    def calculate_hash(self):
        data = str(self.nonce) + "".join([op.to_string() for op in self.set_of_operations])
        return Hash.toSHA1(data)


class Block:
    def __init__(self, transactions, prev_hash):
        self.prev_hash = prev_hash
        self.set_of_transactions = transactions
        self.timestamp = time.time()
        self.blockID = self.calculate_hash()

    def calculate_hash(self):
        tx_data = "".join([tx.transactionID for tx in self.set_of_transactions])
        return Hash.toSHA1(self.prev_hash + tx_data + str(self.timestamp))


class Blockchain:
    def __init__(self):
        self.coin_database = {}
        self.block_history = []
        self.tx_database = []
        self.faucet_coins = 1000

    def init_blockchain(self):
        genesis_block = Block([], "0")
        self.block_history.append(genesis_block)
        print("Blockchain initialized with Genesis Block.")

    def get_token_from_faucet(self, account, amount):
        if account.accountID not in self.coin_database:
            self.coin_database[account.accountID] = 0

        self.coin_database[account.accountID] += amount
        account.update_balance(amount)
        print(f"Faucet: {amount} coins added to {account.accountID}")

    def validate_block(self, block):
        last_block = self.block_history[-1]
        if block.prev_hash != last_block.blockID:
            print("Error: Invalid Previous Hash")
            return False

        for tx in block.set_of_transactions:
            if tx.transactionID in self.tx_database:
                print(f"Error: Transaction {tx.transactionID} already exists")
                return False

            for op in tx.set_of_operations:
                if not Operation.verify_operation(op):
                    print("Error: Invalid Signature")
                    return False

                sender_balance = self.coin_database.get(op.sender.accountID, 0)
                if sender_balance < op.amount:
                    print(f"Error: Insufficient funds for {op.sender.accountID}")
                    return False

        for tx in block.set_of_transactions:
            self.tx_database.append(tx.transactionID)
            for op in tx.set_of_operations:
                self.coin_database[op.sender.accountID] -= op.amount
                op.sender.update_balance(-op.amount)

                if op.receiver.accountID not in self.coin_database:
                    self.coin_database[op.receiver.accountID] = 0
                self.coin_database[op.receiver.accountID] += op.amount
                op.receiver.update_balance(op.amount)

        self.block_history.append(block)
        print(f"Block {block.blockID} successfully added!")
        return True

    def show_coin_database(self):
        print("\n--- Coin Database ---")
        for acc, bal in self.coin_database.items():
            print(f"{acc}: {bal}")
        print("---------------------")


if __name__ == "__main__":
    my_chain = Blockchain()
    my_chain.init_blockchain()

    alice = Account("Alice")
    alice_keys = KeyPair()
    alice.add_key_pair_to_wallet(alice_keys)

    bob = Account("Bob")
    bob_keys = KeyPair()
    bob.add_key_pair_to_wallet(bob_keys)

    my_chain.get_token_from_faucet(alice, 100)
    my_chain.show_coin_database()

    print("\nCreating transaction: Alice -> Bob (40 coins)...")
    op1 = alice.create_payment_op(bob, 40)

    tx1 = Transaction([op1], nonce=1)

    last_hash = my_chain.block_history[-1].blockID
    new_block = Block([tx1], last_hash)

    my_chain.validate_block(new_block)
    my_chain.show_coin_database()

    print("\nAttempting invalid transaction (Alice tries to send 1000 coins)...")
    op_invalid = alice.create_payment_op(bob, 1000)
    tx_invalid = Transaction([op_invalid], nonce=2)
    bad_block = Block([tx_invalid], new_block.blockID)

    my_chain.validate_block(bad_block)