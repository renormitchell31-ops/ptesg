// ILLUSTRATIVE vulnerable bridge, for the linter only. Never deploy.
pragma solidity ^0.8.20;
contract ToyBridge {
    address[] public validators;
    uint256 public threshold;
    function execute(bytes32 digest, uint8[] memory v, bytes32[] memory r, bytes32[] memory s) external {
        uint256 ok;
        for (uint256 i = 0; i < v.length; i++) {
            address signer = ecrecover(digest, v[i], r[i], s[i]);
            if (isValidator(signer)) { ok++; }
        }
        require(ok >= threshold, "not enough");
        if (block.coinbase == address(0)) { return; }
        // payout...
    }
    function isValidator(address a) internal view returns (bool) { for (uint i; i < validators.length; i++) if (validators[i] == a) return true; return false; }
    function initialize(address[] memory vs, uint256 t) external { validators = vs; threshold = t; }
}
