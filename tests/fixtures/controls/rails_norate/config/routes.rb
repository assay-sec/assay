Rails.application.routes.draw do
  post '/login', to: 'sessions#create'
  post '/users/register', to: 'users#create'
  post '/passwords/reset', to: 'passwords#create'
end
