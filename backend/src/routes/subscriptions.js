'use strict';
const express = require('express');
const router = express.Router();
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const { query, transaction } = require('../config/database');
const { requireMinRole } = require('../middleware/rbac');
const logger = require('../utils/logger');

// GET /api/subscriptions/current
router.get('/current', async (req, res) => {
  try {
    const result = await query(
      `SELECT s.*, p.display_name, p.monthly_price_usd, p.features as plan_features, p.data_retention_days
       FROM subscriptions s
       JOIN subscription_plans p ON p.tier = s.tier
       WHERE s.organization_id = $1`,
      [req.user.organization_id]
    );
    res.json(result.rows[0] || null);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch subscription' });
  }
});

// GET /api/subscriptions/plans
router.get('/plans', async (req, res) => {
  try {
    const result = await query('SELECT * FROM subscription_plans ORDER BY monthly_price_usd ASC');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch plans' });
  }
});

// POST /api/subscriptions/create-checkout
router.post('/create-checkout', requireMinRole('admin'), async (req, res) => {
  try {
    const { tier, billingInterval = 'monthly' } = req.body;
    const validTiers = ['starter', 'professional', 'enterprise'];
    if (!validTiers.includes(tier)) return res.status(400).json({ error: 'Invalid tier' });

    const planResult = await query('SELECT * FROM subscription_plans WHERE tier = $1', [tier]);
    const plan = planResult.rows[0];

    let priceId = billingInterval === 'annual' ? plan.stripe_annual_price_id : plan.stripe_monthly_price_id;
    
    // If Stripe price IDs not configured, create them dynamically
    if (!priceId) {
      const stripePrice = await stripe.prices.create({
        currency: 'usd',
        unit_amount: Math.round((billingInterval === 'annual' ? plan.annual_price_usd : plan.monthly_price_usd) * 100),
        recurring: { interval: billingInterval === 'annual' ? 'year' : 'month' },
        product_data: { name: `SOC Platform ${plan.display_name}` }
      });
      priceId = stripePrice.id;
    }

    // Get or create Stripe customer
    const subResult = await query(
      'SELECT stripe_customer_id FROM subscriptions WHERE organization_id = $1',
      [req.user.organization_id]
    );

    let customerId = subResult.rows[0]?.stripe_customer_id;
    if (!customerId) {
      const customer = await stripe.customers.create({
        email: req.user.email,
        name: req.user.org_name,
        metadata: { organizationId: req.user.organization_id }
      });
      customerId = customer.id;
      await query(
        'UPDATE subscriptions SET stripe_customer_id = $1 WHERE organization_id = $2',
        [customerId, req.user.organization_id]
      );
    }

    const session = await stripe.checkout.sessions.create({
      customer: customerId,
      mode: 'subscription',
      payment_method_types: ['card'],
      line_items: [{ price: priceId, quantity: 1 }],
      success_url: `${process.env.FRONTEND_URL}/settings/billing?success=true`,
      cancel_url: `${process.env.FRONTEND_URL}/settings/billing?cancelled=true`,
      metadata: { organizationId: req.user.organization_id, tier },
      subscription_data: {
        metadata: { organizationId: req.user.organization_id, tier }
      }
    });

    res.json({ checkoutUrl: session.url, sessionId: session.id });
  } catch (err) {
    logger.error('Checkout creation error:', err);
    res.status(500).json({ error: 'Failed to create checkout session' });
  }
});

// POST /api/subscriptions/portal
router.post('/portal', requireMinRole('admin'), async (req, res) => {
  try {
    const result = await query(
      'SELECT stripe_customer_id FROM subscriptions WHERE organization_id = $1',
      [req.user.organization_id]
    );

    if (!result.rows[0]?.stripe_customer_id) {
      return res.status(400).json({ error: 'No active Stripe subscription' });
    }

    const session = await stripe.billingPortal.sessions.create({
      customer: result.rows[0].stripe_customer_id,
      return_url: `${process.env.FRONTEND_URL}/settings/billing`
    });

    res.json({ portalUrl: session.url });
  } catch (err) {
    logger.error('Portal session error:', err);
    res.status(500).json({ error: 'Failed to create portal session' });
  }
});

// POST /api/webhooks/stripe (raw body - registered in server.js before auth middleware)
const handleStripeWebhook = async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.rawBody || req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).json({ error: 'Webhook signature invalid' });
  }

  try {
    switch (event.type) {
      case 'checkout.session.completed': {
        const session = event.data.object;
        const { organizationId, tier } = session.metadata;
        if (organizationId) {
          await query(
            `UPDATE subscriptions SET 
               tier = $1, status = 'active', stripe_subscription_id = $2,
               current_period_start = NOW(), current_period_end = NOW() + INTERVAL '1 month'
             WHERE organization_id = $3`,
            [tier, session.subscription, organizationId]
          );
        }
        break;
      }
      case 'customer.subscription.updated': {
        const sub = event.data.object;
        const orgResult = await query(
          'SELECT organization_id FROM subscriptions WHERE stripe_subscription_id = $1',
          [sub.id]
        );
        if (orgResult.rows[0]) {
          await query(
            `UPDATE subscriptions SET status = $1, current_period_end = to_timestamp($2), cancel_at_period_end = $3
             WHERE stripe_subscription_id = $4`,
            [sub.status, sub.current_period_end, sub.cancel_at_period_end, sub.id]
          );
        }
        break;
      }
      case 'customer.subscription.deleted': {
        await query(
          `UPDATE subscriptions SET status = 'cancelled', tier = 'starter'
           WHERE stripe_subscription_id = $1`,
          [event.data.object.id]
        );
        break;
      }
      case 'invoice.payment_failed': {
        const invoice = event.data.object;
        const orgResult = await query(
          'SELECT organization_id FROM subscriptions WHERE stripe_customer_id = $1',
          [invoice.customer]
        );
        if (orgResult.rows[0]) {
          await query(
            `UPDATE subscriptions SET status = 'past_due' WHERE organization_id = $1`,
            [orgResult.rows[0].organization_id]
          );
        }
        break;
      }
    }
    res.json({ received: true });
  } catch (err) {
    logger.error('Webhook processing error:', err);
    res.status(500).json({ error: 'Webhook processing failed' });
  }
};

module.exports = router;
module.exports.handleStripeWebhook = handleStripeWebhook;
