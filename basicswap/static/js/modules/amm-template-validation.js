(function() {
    const VALID_OFFER_MODES = ['legacy', 'one_time', 'fixed_total', 'standing'];
    const MIN_OFFER_VALID_SECONDS = 600;
    function minimumFor(coin) {
        const value = window.ammTablesConfig.offerMinimums[String(coin).toLowerCase()];
        return value ? value.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '') : '';
    }

    function offerSizeError(offer) {
        const minimum = minimumFor(offer.coin_from);
        if (!minimum) return 'Select a selling coin with a known minimum.';
        const amount = Number(offer.amount);
        if (!Number.isFinite(amount) || amount < Number(minimum)) {
            return 'Offer amount must be at least ' + minimum + ' ' + offer.coin_from + '.';
        }
        if (offer.amount_step !== undefined) {
            const step = Number(offer.amount_step);
            if (!Number.isFinite(step) || step < Number(minimum)) {
                return 'Offer size increment must be at least ' + minimum + ' ' + offer.coin_from + '.';
            }
            if (step > amount) return 'Offer size increment cannot exceed the offer amount.';
        }
        return '';
    }

    function isPositiveNumber(value) {
        const n = parseFloat(value);
        return !isNaN(n) && n > 0;
    }

    function validateOffer(offer) {
        const errors = [];

        if (!offer.name || !String(offer.name).trim()) {
            errors.push('Name is required and cannot be empty.');
        }

        if (!offer.coin_from || !offer.coin_to) {
            errors.push('Please select both Coin From and Coin To.');
        } else if (offer.coin_from === offer.coin_to) {
            errors.push('Coin From and Coin To must be different.');
        }

        const amount = Number(offer.amount);
        const sizeError = offerSizeError(offer);
        if (sizeError) errors.push(sizeError);

        if (offer.offer_valid_seconds !== undefined && offer.offer_valid_seconds !== null && offer.offer_valid_seconds !== '') {
            const seconds = parseInt(offer.offer_valid_seconds);
            if (isNaN(seconds) || seconds < MIN_OFFER_VALID_SECONDS) {
                errors.push('Offer valid seconds must be at least ' + MIN_OFFER_VALID_SECONDS + ' (10 minutes).');
            }
        }

        const mode = offer.offer_mode || 'standing';
        if (VALID_OFFER_MODES.indexOf(mode) === -1) {
            errors.push('Invalid offer mode.');
        }

        if (mode === 'standing' && offer.min_coin_from_amt !== undefined && offer.min_coin_from_amt !== null && offer.min_coin_from_amt !== '') {
            const floor = parseFloat(offer.min_coin_from_amt);
            if (isNaN(floor) || floor < 0) {
                errors.push('Minimum Balance must be zero or greater.');
            }
        }

        if (mode === 'fixed_total') {
            const total = parseFloat(offer.total_to_sell);
            if (isNaN(total) || (!isNaN(amount) && total < amount)) {
                errors.push('Total to Sell must be at least the offer amount.');
            }
        }

        return { valid: errors.length === 0, errors: errors };
    }

    function validateBid(bid) {
        const errors = [];

        if (!bid.name || !String(bid.name).trim()) {
            errors.push('Name is required and cannot be empty.');
        }

        if (!bid.coin_from || !bid.coin_to) {
            errors.push('Please select both Coin From and Coin To.');
        } else if (bid.coin_from === bid.coin_to) {
            errors.push('Coin From and Coin To must be different.');
        }

        if (!isPositiveNumber(bid.amount)) {
            errors.push('Amount must be greater than zero.');
        }

        return { valid: errors.length === 0, errors: errors };
    }

    window.AmmTemplateValidation = {
        VALID_OFFER_MODES: VALID_OFFER_MODES,
        MIN_OFFER_VALID_SECONDS: MIN_OFFER_VALID_SECONDS,
        minimumFor: minimumFor,
        offerSizeError: offerSizeError,
        validateOffer: validateOffer,
        validateBid: validateBid
    };
})();
