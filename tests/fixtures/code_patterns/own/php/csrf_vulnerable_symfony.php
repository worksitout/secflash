<?php
// Sample for own-php-csrf-off (Symfony): a form with its CSRF check set to false.
use Symfony\Component\OptionsResolver\OptionsResolver;

class AddressType extends AbstractType
{
    public function configureOptions(OptionsResolver $resolver): void
    {
        $resolver->setDefaults([
            'data_class' => Address::class,
            'csrf_protection' => false, // expect: own-php-csrf-off
        ]);
    }
}
